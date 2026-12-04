"""Scale acceptance: 60k ~512-byte names, RSS delta, disk budgets, snapshots."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from symbols import (PackedSymbolLookup, Region, SymbolDeltaStore,
                     _catalog_identity, pack_export)

BUILD = 'build-scale'
N_BASE = 60_000
N_KEPT = 36_000
N_NEW = 24_001
PROJECT_DIR = Path(__file__).parent


def make_name(seed, tag):
    core = ('z_%06d_' % seed) + tag
    return core + 'q' * (500 - len(core))


def logical_bytes(store_dir):
    """Sum of logical file lengths, counting each inode only once."""
    seen = set()
    total = 0
    for root, _dirs, files in os.walk(store_dir):
        for name in files:
            path = Path(root) / name
            stat = path.stat()
            if stat.st_ino not in seen:
                seen.add(stat.st_ino)
                total += stat.st_size
    return total


def catalog_metrics(catalog_bytes):
    _build, catalog = _catalog_identity(catalog_bytes)
    return (sum(catalog.lengths), len(catalog.starts),
            catalog.offsets, catalog.lengths, catalog.starts, catalog.ends)


class ScaleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = TemporaryDirectory()
        cls.dir = Path(cls.root.name)

    @classmethod
    def tearDownClass(cls):
        cls.root.cleanup()

    def _editions(self):
        base_rows = [[i * 0x2000, i * 0x2000 + 0x1000,
                      make_name(i, 'base_')] for i in range(N_BASE)]
        base_source = self.dir / 'base.json'
        base_body = self.dir / 'base.body'
        base_source.write_text(
            json.dumps({'build': BUILD, 'symbols': base_rows}))
        base_cat = pack_export(BUILD, base_source, base_body)
        base_payload = base_body.read_bytes()

        # Keep 36,000 base names (stride permutation) plus 24,001 distinct
        # new names; the target partition therefore shifts every boundary.
        kept_rows = [base_rows[(i * 7) % N_BASE] for i in range(N_KEPT)]
        new_rows = [[(N_BASE + i) * 0x2000,
                     (N_BASE + i) * 0x2000 + 0x1000,
                     make_name(100_000 + i, 'new_')]
                    for i in range(N_NEW)]
        target_rows = kept_rows + new_rows
        target_rows.sort(key=lambda row: row[0])
        target_source = self.dir / 'target.json'
        target_body = self.dir / 'target.body'
        target_source.write_text(
            json.dumps({'build': BUILD, 'symbols': target_rows}))
        target_cat = pack_export(BUILD, target_source, target_body)
        target_payload = target_body.read_bytes()
        return (base_cat, base_payload, target_cat, target_payload,
                kept_rows, new_rows)

    def test_scale_build_and_install_budgets(self):
        (base_cat, base_payload, target_cat, target_payload,
         kept_rows, new_rows) = self._editions()
        B_base, N_base, boff, blen, _bstarts, _bends = \
            catalog_metrics(base_cat)
        B_new, N_new, toff, tlen, tstarts, tends = catalog_metrics(
            target_cat)
        # 60,000 records of 502 bytes each is ~28.7 MiB per edition, i.e.
        # the required "about 30 MiB" body scale.
        self.assertGreaterEqual(B_base, 29_000_000)
        self.assertGreaterEqual(B_new, 29_000_000)
        self.assertEqual(N_base, N_BASE)
        self.assertEqual(N_new, N_KEPT + N_NEW)

        base_cat_path = self.dir / 'base.catalog'
        target_cat_path = self.dir / 'target.catalog'
        base_cat_path.write_bytes(base_cat)
        target_cat_path.write_bytes(target_cat)
        delta_path = self.dir / 'scale-records.bin'
        manifest_path = self.dir / 'scale-manifest.json'
        worker = PROJECT_DIR / 'delta_build_worker.py'

        proc = subprocess.run(
            [sys.executable, '-I', str(worker), str(base_cat_path),
             str(self.dir / 'base.body'), str(target_cat_path),
             str(self.dir / 'target.body'), str(delta_path),
             str(manifest_path), BUILD],
            cwd=str(self.dir), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        delta = json.loads(manifest_path.read_text())

        self.assertTrue(report['base_each_once'])
        self.assertTrue(report['target_each_once'])
        self.assertEqual(report['base_range_reads'],
                         report['base_ranges_declared'])
        self.assertEqual(report['target_range_reads'],
                         report['target_ranges_declared'])
        transferred = report['destination_bytes']
        self.assertEqual(transferred, report['literal_bytes'])
        self.assertEqual(report['literal_count'], N_NEW)
        self.assertEqual(delta['base'], report['base_catalog_sha256'])
        self.assertEqual(delta['target'], report['target_catalog_sha256'])

        print('\n[scale] base body B=%d (%.1f MiB), target B=%d (%.1f MiB)'
              % (B_base, B_base / 2 ** 20, B_new, B_new / 2 ** 20))
        print('[scale] transferred literal bytes=%d (%.2f MiB); '
              'base ranges read=%d, target ranges read=%d'
              % (transferred, transferred / 2 ** 20,
                 report['base_range_reads'],
                 report['target_range_reads']))
        print('[scale] fresh-process peak-RSS delta=%d KiB '
              '(budget 49152 KiB)' % report['rss_growth_kib'])
        self.assertLessEqual(report['rss_growth_kib'], 48 * 1024)

        # ---- receiver side ------------------------------------------------
        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)

        class BodyReader:
            def __init__(self, payload):
                self.payload = payload

            def __call__(self, offset, count):
                return self.payload[offset:offset + count]

        store.bootstrap(BUILD, base_cat, BodyReader(base_payload))
        literal_file = delta_path.read_bytes()
        fetch_calls = []
        in_flight_samples = []

        def fetch(offset, count):
            fetch_calls.append((offset, count))
            in_flight_samples.append(logical_bytes(store_dir))
            return literal_file[offset:offset + count]

        old_snapshot = store.snapshot()
        with old_snapshot as (build, old_catalog, old_read):
            target_digest = store.apply(BUILD, target_cat, delta, fetch)
            self.assertEqual(target_digest, delta['target'])

            budget_two = (B_base + B_new + 4 * 2 ** 20
                          + 24 * (N_base + N_new))
            # During the transfer the store must stay within the two-version
            # budget at every observed point.
            self.assertTrue(in_flight_samples)
            self.assertLessEqual(max(in_flight_samples), budget_two)
            with_old = logical_bytes(store_dir)
            self.assertLessEqual(with_old, budget_two)
            print('[scale] disk with old snapshot open: %d bytes; '
                  'two-version budget %d; headroom %d'
                  % (with_old, budget_two, budget_two - with_old))

            # A PC that the old edition resolves but the target dropped: the
            # old snapshot keeps its name, the new edition only proves a gap.
            kept_indices = {(i * 7) % N_BASE for i in range(N_KEPT)}
            dropped_index = next(i for i in range(N_BASE)
                                 if i not in kept_indices)
            dropped_pc = dropped_index * 0x2000 + 5
            region = Region(0, (N_BASE + N_NEW) * 0x2000, 0, build)
            old_lookup = PackedSymbolLookup(
                {build: (old_catalog, old_read)})
            old_frame = old_lookup.resolve(
                [region], [(dropped_pc, True)], max_bytes=192 << 10)[0]
            self.assertEqual(old_frame.status, 'resolved')
            self.assertEqual(old_frame.symbol,
                             make_name(dropped_index, 'base_'))

            with store.snapshot() as (_, new_catalog, new_read):
                new_lookup = PackedSymbolLookup(
                    {build: (new_catalog, new_read)})
                new_dropped = new_lookup.resolve(
                    [region], [(dropped_pc, True)],
                    max_bytes=192 << 10)[0]
                self.assertEqual(new_dropped.status, 'symbol gap')

                # First and last target PCs resolve through the new snapshot,
                # with the exact displacement and half-open semantics.
                first_pc = tstarts[0] + 1
                last_pc = tstarts[-1] + 1
                edges = new_lookup.resolve(
                    [region], [(first_pc, True), (last_pc, True)],
                    max_bytes=192 << 10)
                self.assertTrue(
                    all(frame.status == 'resolved' for frame in edges))
                self.assertEqual(edges[0].displacement, 1)
                self.assertEqual(edges[1].displacement, 1)
                # One past the last symbol end is a gap, not the symbol.
                past_end = new_lookup.resolve(
                    [region], [(tends[-1], True)],
                    max_bytes=192 << 10)[0]
                self.assertEqual(past_end.status, 'symbol gap')

                # A repeated PC returns identical names and displacements.
                dup_pc = new_rows[5][0] + 3
                dup_frames = new_lookup.resolve(
                    [region], [(dup_pc, True), (dup_pc, True)],
                    max_bytes=192 << 10)
                self.assertEqual(dup_frames[0].symbol,
                                 dup_frames[1].symbol)
                self.assertEqual(dup_frames[0].displacement,
                                 dup_frames[1].displacement)
                self.assertEqual(dup_frames[0].symbol,
                                 make_name(100_000 + 5, 'new_'))

        # The old snapshot is now closed; a fresh instance reclaims the
        # superseded edition, leaving only the single-version budget.
        SymbolDeltaStore(store_dir)
        final_total = logical_bytes(store_dir)
        single_budget = B_new + 4 * 2 ** 20 + 24 * N_new
        print('[scale] disk after old snapshot closed: %d bytes; single-'
              'version budget %d; headroom %d'
              % (final_total, single_budget,
                 single_budget - final_total))
        self.assertLessEqual(final_total, single_budget)

        print('[scale] dropped PC=%#x old=%r+%d; new status=%s'
              % (dropped_pc, old_frame.symbol, old_frame.displacement,
                 new_dropped.status))
        self.assertEqual(len(fetch_calls), N_NEW)


if __name__ == '__main__':
    unittest.main()
