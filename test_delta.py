"""Tests for incremental symbol archives (build_symbol_delta / SymbolDeltaStore)."""
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from symbols import (PackedSymbolLookup, Region, SymbolDeltaIntegrityError,
                     SymbolDeltaStore, _validate_delta_manifest,
                     build_symbol_delta, pack_export)

BUILD = 'build-delta'


def write_export(path, build, rows):
    path.write_text(json.dumps({'build': build, 'symbols': rows}),
                    encoding='utf-8')


def make_name(seed, tag, width=500):
    core = ('n_%05d_' % seed) + tag
    return core + 'x' * (width - len(core))


def fixture_rows(count, tag, start=0):
    rows = []
    for i in range(count):
        rows.append([(start + i) * 0x1000, (start + i) * 0x1000 + 0x800,
                     make_name(i, tag)])
    return rows


def pack_rows(root, name, build, rows):
    source = root / (name + '.json')
    body = root / (name + '.body')
    write_export(source, build, rows)
    catalog = pack_export(build, source, body)
    return catalog, body


class CountingReader:
    def __init__(self, payload):
        self.payload = payload
        self.calls = []

    def __call__(self, offset, count):
        self.calls.append((offset, count))
        return self.payload[offset:offset + count]


class RecordingFetcher:
    def __init__(self, payload, fail_at=None, bad_at=None):
        self.payload = payload
        self.calls = []
        self.fail_at = fail_at
        self.bad_at = bad_at

    def __call__(self, offset, count):
        index = len(self.calls)
        self.calls.append((offset, count))
        if self.fail_at is not None and index == self.fail_at:
            os._exit(7)
        if self.bad_at is not None and index == self.bad_at:
            chunk = bytearray(self.payload[offset:offset + count])
            chunk[0] ^= 0x01
            return bytes(chunk)
        return self.payload[offset:offset + count]


def build_delta_fixture(root):
    """Scenario-1 fixture: prepend + replace + duplicated replacement."""
    base_rows = fixture_rows(20, 'base_')
    base_cat, base_body = pack_rows(root, 'base', BUILD, base_rows)
    target_rows = [[(i + 2) * 0x1000, (i + 2) * 0x1000 + 0x800,
                    make_name(i, 'base_')] for i in range(20)]
    target_rows[5] = [7 * 0x1000, 7 * 0x1000 + 0x800, make_name(9001, 'newA_')]
    target_rows.append([0x1000, 0x1800, make_name(9002, 'newP_')])
    target_rows.append([0x40000, 0x40800, make_name(9001, 'newA_')])
    target_rows.sort(key=lambda row: row[0])
    target_cat, target_body = pack_rows(root, 'target', BUILD, target_rows)
    return base_cat, base_body, target_cat, target_body


class BuildDeltaTests(unittest.TestCase):
    def setUp(self):
        self.root = TemporaryDirectory()
        self.dir = Path(self.root.name)

    def tearDown(self):
        self.root.cleanup()

    def test_only_new_records_transferred_and_ranges_read_once(self):
        base_cat, base_body, target_cat, target_body = \
            build_delta_fixture(self.dir)
        base_reader = CountingReader(base_body.read_bytes())
        target_reader = CountingReader(target_body.read_bytes())
        delta_path = self.dir / 'records.bin'
        delta = build_symbol_delta(
            (BUILD, base_cat, base_reader),
            (BUILD, target_cat, target_reader), delta_path)

        self.assertEqual(len(delta['literals']), 2)
        self.assertEqual(delta_path.stat().st_size,
                         sum(row[1] for row in delta['literals']))
        kinds = [desc[0] for descs in delta['ranges'] for desc in descs]
        self.assertEqual(kinds.count('literal'), 3)  # duplicated newA twice
        self.assertEqual(kinds.count('copy'), 19)    # one base name replaced
        self.assertEqual(len(kinds), 22)
        from symbols import _catalog_identity
        _, base_parsed = _catalog_identity(base_cat)
        _, target_parsed = _catalog_identity(target_cat)
        self.assertEqual(sorted(base_reader.calls),
                         sorted(zip(base_parsed.offsets, base_parsed.lengths)))
        self.assertEqual(len(base_reader.calls), len(base_parsed.lengths))
        self.assertEqual(sorted(target_reader.calls),
                         sorted(zip(target_parsed.offsets,
                                    target_parsed.lengths)))
        self.assertEqual(len(target_reader.calls), len(target_parsed.lengths))
        # Catalog digest bindings.
        self.assertEqual(delta['base'],
                         hashlib.sha256(base_cat).hexdigest())
        self.assertEqual(delta['target'],
                         hashlib.sha256(target_cat).hexdigest())

    def test_smallest_source_position_wins_for_duplicate_base_records(self):
        rows = fixture_rows(6, 'dup_')
        # Two identical names at different positions in the base edition.
        rows[2][2] = rows[4][2]
        base_cat, base_body = pack_rows(self.dir, 'base2', BUILD, rows)
        target_rows = [[(i + 1) * 0x1000, (i + 1) * 0x1000 + 0x800, row[2]]
                       for i, row in enumerate(rows)]
        target_cat, target_body = pack_rows(
            self.dir, 'target2', BUILD, target_rows)
        delta = build_symbol_delta(
            (BUILD, base_cat, CountingReader(base_body.read_bytes())),
            (BUILD, target_cat, CountingReader(target_body.read_bytes())),
            self.dir / 'r2.bin')
        copies = [desc for descs in delta['ranges'] for desc in descs
                  if desc[0] == 'copy']
        # Both copies of the duplicated record reference the earliest slot.
        dup_refs = {(desc[2], desc[3]) for desc in copies
                    if (desc[2], desc[3]) == (0, 2)}
        self.assertTrue(dup_refs)
        self.assertFalse(any(desc[2] == 0 and desc[3] == 4
                             for desc in copies))

    def test_corrupt_last_range_fails_and_keeps_destination_bytes(self):
        base_cat, base_body, target_cat, target_body = \
            build_delta_fixture(self.dir)
        payload = target_body.read_bytes()
        original = b'preserved-delta-bytes'
        delta_path = self.dir / 'records.bin'
        delta_path.write_bytes(original)

        class CorruptLast(CountingReader):
            def __call__(self, offset, count):
                data = super().__call__(offset, count)
                if offset + count == len(self.payload):
                    data = bytearray(data)
                    data[-1] ^= 0xFF
                    return bytes(data)
                return data

        with self.assertRaises(SymbolDeltaIntegrityError):
            build_symbol_delta(
                (BUILD, base_cat, CountingReader(base_body.read_bytes())),
                (BUILD, target_cat, CorruptLast(payload)), delta_path)
        self.assertEqual(delta_path.read_bytes(), original)
        self.assertEqual(
            [p.name for p in self.dir.glob('*.tmp')], [])

    def test_empty_archive_and_empty_transfer_are_valid(self):
        empty_cat, empty_body = pack_rows(self.dir, 'empty', BUILD, [])
        delta_path = self.dir / 'empty.bin'
        reader = CountingReader(empty_body.read_bytes())
        delta = build_symbol_delta(
            (BUILD, empty_cat, reader), (BUILD, empty_cat, reader),
            delta_path)
        self.assertEqual(delta['ranges'], ())
        self.assertEqual(delta['literals'], ())
        self.assertEqual(delta_path.stat().st_size, 0)

    def test_boolean_integers_are_rejected(self):
        base_cat, base_body, target_cat, target_body = \
            build_delta_fixture(self.dir)
        good_delta = build_symbol_delta(
            (BUILD, base_cat, CountingReader(base_body.read_bytes())),
            (BUILD, target_cat, CountingReader(target_body.read_bytes())),
            self.dir / 'ok.bin')
        bad = json.loads(json.dumps(good_delta))
        bad['ranges'] = [[('copy', True, 0, 0)]]
        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        store.bootstrap(BUILD, base_cat, CountingReader(base_body.read_bytes()))
        with self.assertRaises(ValueError):
            store.apply(BUILD, target_cat, bad,
                        CountingReader(self.dir.joinpath('ok.bin')
                                       .read_bytes()))

    def test_reader_oserror_propagates_unchanged(self):
        base_cat, base_body, target_cat, target_body = \
            build_delta_fixture(self.dir)

        def raise_oserror(offset, count):
            raise OSError('boom')

        with self.assertRaises(OSError):
            build_symbol_delta(
                (BUILD, base_cat, raise_oserror),
                (BUILD, target_cat, CountingReader(target_body.read_bytes())),
                self.dir / 'e.bin')

    def test_short_read_is_integrity_error(self):
        base_cat, base_body, target_cat, target_body = \
            build_delta_fixture(self.dir)

        def short(offset, count):
            return b''

        with self.assertRaises(SymbolDeltaIntegrityError):
            build_symbol_delta(
                (BUILD, base_cat, short),
                (BUILD, target_cat, CountingReader(target_body.read_bytes())),
                self.dir / 's.bin')


WORKER_SOURCE = r'''
import json
import os
import sys
from pathlib import Path

# Running under -I keeps cwd and PYTHONPATH off sys.path; point at the
# project directory the parent test process passes explicitly.
sys.path.insert(0, os.environ['SYMBOL_PROJECT'])
from symbols import SymbolDeltaStore

mode, store_dir, build, target_cat_file, delta_file, literal_file, \
    fail_index = sys.argv[1:8]
store = SymbolDeltaStore(store_dir)
target_cat = Path(target_cat_file).read_bytes()
payload = Path(literal_file).read_bytes()
delta = json.loads(Path(delta_file).read_text())
# fail_index names a global literal index; after a resume earlier literals
# are served locally, so map it onto this process's fetch-call ordinal.
target_local_call = int(fail_index)
for state_file in Path(store_dir, 'staging').rglob('state.bin'):
    raw = state_file.read_bytes()
    if raw[:8] == b'SDLSTA1\x00':
        target_local_call -= int.from_bytes(raw[8:], 'big')
calls = []

def fetch(offset, count):
    index = len(calls)
    calls.append((offset, count))
    if mode == 'kill' and index == target_local_call:
        sys.stdout.flush()
        os._exit(7)
    if mode == 'bad' and index == target_local_call:
        chunk = bytearray(payload[offset:offset + count])
        chunk[0] ^= 0x01
        return bytes(chunk)
    return payload[offset:offset + count]

try:
    digest = store.apply(build, target_cat,
                         json.loads(Path(delta_file).read_text()), fetch)
    print(json.dumps({'ok': True, 'digest': digest, 'calls': calls}))
except Exception as exc:
    print(json.dumps({'ok': False, 'error': type(exc).__name__,
                      'calls': calls}))
'''


class StoreInstallTests(unittest.TestCase):
    def setUp(self):
        self.root = TemporaryDirectory()
        self.dir = Path(self.root.name)
        (base_cat, base_body, target_cat,
         target_body) = build_delta_fixture(self.dir)
        self.base_cat = base_cat
        self.base_body = base_body
        self.target_cat = target_cat
        self.target_body = target_body
        self.base_reader = CountingReader(base_body.read_bytes())
        self.delta_path = self.dir / 'records.bin'
        self.delta = build_symbol_delta(
            (BUILD, base_cat, CountingReader(base_body.read_bytes())),
            (BUILD, target_cat, CountingReader(target_body.read_bytes())),
            self.delta_path)
        self.literal_payload = self.delta_path.read_bytes()
        self.worker = self.dir / ('worker_%d.py' % os.getpid())
        self.worker.write_text(WORKER_SOURCE)

    def tearDown(self):
        self.root.cleanup()

    def _store(self):
        store_dir = self.dir / 'store'
        store_dir.mkdir(exist_ok=True)
        store = SymbolDeltaStore(store_dir)
        return store_dir, store

    def _bootstrap(self, store):
        return store.bootstrap(
            BUILD, self.base_cat, CountingReader(self.base_body.read_bytes()))

    def test_bootstrap_twice_raises_and_failure_is_retryable(self):
        store_dir, store = self._store()
        digest = self._bootstrap(store)
        self.assertEqual(digest, hashlib.sha256(self.base_cat).hexdigest())
        with self.assertRaises(ValueError):
            self._bootstrap(store)
        # No partial versions are openable.
        reopened = SymbolDeltaStore(store_dir)
        with reopened.snapshot() as snap:
            self.assertEqual(snap[0], BUILD)

    def test_wrong_base_catalog_rejected_without_any_fetch(self):
        # Build a second, distinct catalog of the same build name.
        other_rows = fixture_rows(20, 'other_')
        other_cat, other_body = pack_rows(self.dir, 'other', BUILD,
                                          other_rows)
        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        store.bootstrap(BUILD, other_cat,
                        CountingReader(other_body.read_bytes()))
        fetcher = RecordingFetcher(self.literal_payload)
        with self.assertRaises(ValueError):
            store.apply(BUILD, self.target_cat, self.delta, fetcher)
        self.assertEqual(fetcher.calls, [])

    def test_bad_copy_reference_fails_final_digest_and_base_stays_queryable(self):
        tampered = json.loads(json.dumps(self.delta))
        # Point one copy reference at a different base record.
        first_range = tampered['ranges'][0]
        for index, desc in enumerate(first_range):
            if desc[0] == 'copy':
                first_range[index] = ['copy', desc[1],
                                      desc[2], (desc[3] + 1) % 20]
                break
        store_dir, store = self._store()
        self._bootstrap(store)
        with self.assertRaises(SymbolDeltaIntegrityError):
            store.apply(BUILD, self.target_cat, tampered,
                        RecordingFetcher(self.literal_payload))
        # The active edition is untouched and still readable.
        reopened = SymbolDeltaStore(store_dir)
        with reopened.snapshot() as (build, catalog, read_at):
            lookup = PackedSymbolLookup({build: (catalog, read_at)})
            region = Region(0, 0x100000, 0, build)
            frames = lookup.resolve([region], [(5, True)],
                                    max_bytes=192 << 10)
            self.assertEqual(frames[0].status, 'resolved')
            self.assertEqual(frames[0].symbol, make_name(0, 'base_'))

    def _run_worker(self, mode, fail_index):
        store_dir = self.dir / 'store'
        cat_file = self.dir / 'target_cat.bin'
        cat_file.write_bytes(self.target_cat)
        delta_json = self.dir / 'delta.json'
        delta_json.write_text(json.dumps(self.delta))
        env = dict(os.environ)
        env['SYMBOL_PROJECT'] = str(Path(__file__).parent)
        proc = subprocess.run(
            [sys.executable, '-I', str(self.worker), mode, str(store_dir),
             BUILD, str(cat_file), str(delta_json), str(self.delta_path),
             str(fail_index)],
            cwd=str(self.dir), env=env, capture_output=True, text=True)
        return proc

    def test_interrupted_install_resumes_without_re_fetch(self):
        store_dir, store = self._store()
        self._bootstrap(store)

        # A delta with three distinct literals lets the first worker save
        # two records before being killed inside the third fetch.
        three_rows = [[(i + 4) * 0x1000, (i + 4) * 0x1000 + 0x800,
                       make_name(i, 'base_')] for i in range(18)]
        three_rows.append([0x1000, 0x1800, make_name(9100, 'litP_')])
        three_rows.append([0x2000, 0x2800, make_name(9101, 'litQ_')])
        three_rows.append([0x3000, 0x3800, make_name(9102, 'litR_')])
        three_rows.sort(key=lambda row: row[0])
        three_cat, three_body = pack_rows(self.dir, 'three', BUILD,
                                          three_rows)
        three_delta_path = self.dir / 'three.bin'
        three_delta = build_symbol_delta(
            (BUILD, self.base_cat,
             CountingReader(self.base_body.read_bytes())),
            (BUILD, three_cat, CountingReader(three_body.read_bytes())),
            three_delta_path)
        self.assertEqual(len(three_delta['literals']), 3)
        three_payload = three_delta_path.read_bytes()

        cat_file = self.dir / 'three_cat.bin'
        cat_file.write_bytes(three_cat)
        delta_json = self.dir / 'three_delta.json'
        delta_json.write_text(json.dumps(three_delta))

        def run_worker(mode, fail_index):
            env = dict(os.environ)
            env['SYMBOL_PROJECT'] = str(Path(__file__).parent)
            return subprocess.run(
                [sys.executable, '-I', str(self.worker), mode,
                 str(store_dir), BUILD, str(cat_file), str(delta_json),
                 str(three_delta_path), str(fail_index)],
                cwd=str(self.dir), env=env, capture_output=True, text=True)

        # First attempt: killed while asking for the third record.
        killed = run_worker('kill', 2)
        self.assertEqual(killed.returncode, 7)
        self.assertEqual(killed.stdout, '')

        # Reopening: old edition still queryable; staging is not active.
        reopened = SymbolDeltaStore(store_dir)
        with reopened.snapshot() as (build, catalog, read_at):
            lookup = PackedSymbolLookup({build: (catalog, read_at)})
            region = Region(0, 0x100000, 0, build)
            frame = lookup.resolve([region], [(5, True)],
                                   max_bytes=192 << 10)[0]
            self.assertEqual(frame.symbol, make_name(0, 'base_'))

        # Second attempt: equal-length bad bytes for the third record.
        bad = run_worker('bad', 2)
        result = json.loads(bad.stdout.strip())
        self.assertFalse(result['ok'])
        self.assertEqual(result['error'], 'SymbolDeltaIntegrityError')
        # Resume skips the two records saved before the kill; the third
        # record is the only fetch (and it is rejected).
        self.assertEqual(len(result['calls']), 1)
        third_offset = three_delta['literals'][2][0]
        third_length = three_delta['literals'][2][1]
        self.assertEqual([tuple(call) for call in result['calls']],
                         [(third_offset, third_length)])
        # Still no new active version.
        with reopened.snapshot() as snap:
            self.assertEqual(
                hashlib.sha256(snap[1]).hexdigest(), three_delta['base'])

        # Third attempt: healthy transfer.  Only the third literal is asked
        # for; the first two are never re-requested.
        healthy = run_worker('healthy', 2)
        result = json.loads(healthy.stdout.strip())
        self.assertTrue(result, healthy.stderr)
        self.assertTrue(result['ok'])
        self.assertEqual([tuple(call) for call in result['calls']],
                         [(third_offset, third_length)])
        self.assertEqual(result['digest'], three_delta['target'])

        final = SymbolDeltaStore(store_dir)
        with final.snapshot() as (build, catalog, read_at):
            self.assertEqual(
                hashlib.sha256(catalog).hexdigest(), three_delta['target'])
            lookup = PackedSymbolLookup({build: (catalog, read_at)})
            region = Region(0, 0x100000, 0, build)
            frame = lookup.resolve(
                [region], [(0x3000 + 9, True)],
                max_bytes=192 << 10)[0]
            self.assertEqual(frame.symbol, make_name(9102, 'litR_'))
            self.assertEqual(frame.displacement, 9)

    def test_snapshot_pins_old_version_and_blocks_install(self):
        store_dir, store = self._store()
        self._bootstrap(store)

        old_snapshot = store.snapshot()
        with old_snapshot as (build, old_cat, old_read):
            # Install the new edition while the old snapshot stays open.
            fetcher = RecordingFetcher(self.literal_payload)
            digest = store.apply(BUILD, self.target_cat, self.delta, fetcher)
            self.assertEqual(digest, self.delta['target'])

            # The old snapshot still resolves the old name at that PC.
            old_lookup = PackedSymbolLookup({build: (old_cat, old_read)})
            region = Region(0, 0x100000, 0, build)
            old_frame = old_lookup.resolve(
                [region], [(7 * 0x1000 + 3, True)],
                max_bytes=192 << 10)[0]
            self.assertEqual(old_frame.symbol, make_name(7, 'base_'))
            self.assertEqual(old_frame.displacement, 3)

            # A brand-new snapshot only sees the new edition.
            with store.snapshot() as (_, new_cat, new_read):
                new_lookup = PackedSymbolLookup({build: (new_cat, new_read)})
                new_frame = new_lookup.resolve(
                    [region], [(7 * 0x1000 + 3, True)],
                    max_bytes=192 << 10)[0]
                self.assertEqual(new_frame.symbol,
                                 make_name(9001, 'newA_'))
                self.assertEqual(new_frame.displacement, 3)

            # With the old snapshot still open, the next install is refused
            # before any fetch.
            blocked_fetcher = RecordingFetcher(self.literal_payload)
            with self.assertRaises(RuntimeError):
                store.apply(BUILD, self.target_cat, self.delta,
                            blocked_fetcher)
            self.assertEqual(blocked_fetcher.calls, [])

        # After the old snapshot closes, installs work again and the old
        # edition's storage is released.  The smaller target keeps records
        # that were already reused from the original base edition.
        store2 = SymbolDeltaStore(store_dir)
        smaller_rows = [
            [i * 0x1000, i * 0x1000 + 0x800, make_name(i, 'base_')]
            for i in (0, 2, 4)]
        small_cat, small_body = pack_rows(self.dir, 'small', BUILD,
                                          smaller_rows)
        small_delta = build_symbol_delta(
            (BUILD, self.target_cat,
             CountingReader(self.target_body.read_bytes())),
            (BUILD, small_cat, CountingReader(small_body.read_bytes())),
            self.dir / 'small.bin')
        reused = any(desc[0] == 'copy'
                     for descs in small_delta['ranges'] for desc in descs)
        self.assertTrue(reused)
        store2.apply(BUILD, small_cat, small_delta,
                     RecordingFetcher((self.dir / 'small.bin').read_bytes()))
        reopened = SymbolDeltaStore(store_dir)
        with reopened.snapshot() as (build, catalog, read_at):
            lookup = PackedSymbolLookup({build: (catalog, read_at)})
            region = Region(0, 0x100000, 0, build)
            frame = lookup.resolve([region], [(5, True)],
                                   max_bytes=192 << 10)[0]
            self.assertEqual(frame.symbol, make_name(0, 'base_'))
        # Only one version directory remains.
        versions = [p for p in (store_dir / 'versions').iterdir()
                    if p.is_dir()]
        self.assertEqual(len(versions), 1)

    def test_snapshot_limit_and_no_active_version(self):
        store_dir = self.dir / 'fresh'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        with self.assertRaises(ValueError):
            with store.snapshot():
                pass
        self._bootstrap(store)
        snaps = [store.snapshot() for _ in range(8)]
        for snap in snaps:
            snap.__enter__()
        with self.assertRaises(RuntimeError):
            store.snapshot().__enter__()
        for snap in snaps:
            snap.__exit__(None, None, None)

    def test_new_manifest_clears_old_staging(self):
        store_dir, store = self._store()
        self._bootstrap(store)
        staging_root = store_dir / 'staging'

        def short_fetch(offset, count):
            return self.literal_payload[offset:offset + count - 1]

        with self.assertRaises(SymbolDeltaIntegrityError):
            store.apply(BUILD, self.target_cat, self.delta, short_fetch)
        self.assertEqual(len(list(staging_root.iterdir())), 1)

        # A different valid manifest starts a fresh staging directory.
        other_rows = fixture_rows(10, 'fresh_')
        other_cat, other_body = pack_rows(self.dir, 'other2', BUILD,
                                          other_rows)
        other_delta = build_symbol_delta(
            (BUILD, self.base_cat,
             CountingReader(self.base_body.read_bytes())),
            (BUILD, other_cat, CountingReader(other_body.read_bytes())),
            self.dir / 'other2.bin')
        store.apply(BUILD, other_cat, other_delta,
                    RecordingFetcher((self.dir / 'other2.bin').read_bytes()))
        self.assertEqual(len(list(staging_root.iterdir())), 0)


class EdgeCaseTests(unittest.TestCase):
    def setUp(self):
        self.root = TemporaryDirectory()
        self.dir = Path(self.root.name)

    def tearDown(self):
        self.root.cleanup()

    def test_empty_archive_bootstrap_and_zero_literal_apply(self):
        empty_cat, empty_body = pack_rows(self.dir, 'empty', BUILD, [])
        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        store.bootstrap(BUILD, empty_cat,
                        CountingReader(empty_body.read_bytes()))
        delta = build_symbol_delta(
            (BUILD, empty_cat, CountingReader(empty_body.read_bytes())),
            (BUILD, empty_cat, CountingReader(empty_body.read_bytes())),
            self.dir / 'empty.bin')
        # JSON round-trip form (lists, not tuples) must be accepted.
        json_delta = json.loads(json.dumps(delta))
        fetch_calls = []

        def fetch(offset, count):
            fetch_calls.append((offset, count))
            raise AssertionError('an all-copy delta never fetches')

        digest = store.apply(BUILD, empty_cat, json_delta, fetch)
        self.assertEqual(digest, delta['target'])
        self.assertEqual(fetch_calls, [])
        with store.snapshot() as (build, catalog, read_at):
            lookup = PackedSymbolLookup({build: (catalog, read_at)})
            self.assertEqual(
                lookup.dependencies(build, 0), ())

    def test_tampered_target_binding_rejected_before_fetch(self):
        base_rows = fixture_rows(4, 'a_')
        base_cat, base_body = pack_rows(self.dir, 'b1', BUILD, base_rows)
        target_rows = fixture_rows(5, 't_')
        target_cat, target_body = pack_rows(self.dir, 't1', BUILD,
                                            target_rows)
        delta = build_symbol_delta(
            (BUILD, base_cat, CountingReader(base_body.read_bytes())),
            (BUILD, target_cat, CountingReader(target_body.read_bytes())),
            self.dir / 'd.bin')
        # Hand the receiver a different target catalog with the same build.
        other_rows = fixture_rows(5, 'u_')
        other_cat, _other_body = pack_rows(self.dir, 't2', BUILD,
                                           other_rows)
        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        store.bootstrap(BUILD, base_cat,
                        CountingReader(base_body.read_bytes()))
        calls = []

        def fetch(offset, count):
            calls.append((offset, count))
            return b''

        with self.assertRaises(ValueError):
            store.apply(BUILD, other_cat, delta, fetch)
        self.assertEqual(calls, [])

    def test_wrong_build_catalog_rejected(self):
        rows = fixture_rows(3, 'w_')
        cat, body = pack_rows(self.dir, 'w1', BUILD, rows)
        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        with self.assertRaises(SymbolDeltaIntegrityError):
            store.bootstrap('other-build', cat,
                            CountingReader(body.read_bytes()))
        # A failed bootstrap leaves no openable version.
        with self.assertRaises(ValueError):
            with store.snapshot():
                pass

    def test_bootstrap_failure_is_retryable(self):
        cat, body = pack_rows(self.dir, 'g1', BUILD, fixture_rows(3, 'g_'))
        payload = body.read_bytes()

        class BadReader(CountingReader):
            def __call__(self, offset, count):
                data = super().__call__(offset, count)
                if offset == 0:
                    data = bytearray(data)
                    data[0] ^= 0xFF
                    return bytes(data)
                return data

        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        with self.assertRaises(SymbolDeltaIntegrityError):
            store.bootstrap(BUILD, cat, BadReader(payload))
        with self.assertRaises(ValueError):
            with store.snapshot():
                pass
        # Retry with healthy data succeeds.
        digest = store.bootstrap(BUILD, cat, CountingReader(payload))
        self.assertEqual(digest, hashlib.sha256(cat).hexdigest())

    def test_snapshot_reader_rejects_non_complete_ranges(self):
        cat, body = pack_rows(self.dir, 'r1', BUILD, fixture_rows(3, 'r_'))
        store_dir = self.dir / 'store'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        store.bootstrap(BUILD, cat, CountingReader(body.read_bytes()))
        with store.snapshot() as (build, catalog, read_at):
            with self.assertRaises(ValueError):
                read_at(0, 7)  # not a complete catalog range
            with self.assertRaises(ValueError):
                read_at(1, 16)

    def test_boolean_rejected_throughout_manifest(self):
        base_cat, base_body, target_cat, target_body = \
            build_delta_fixture(self.dir)
        delta = build_symbol_delta(
            (BUILD, base_cat, CountingReader(base_body.read_bytes())),
            (BUILD, target_cat, CountingReader(target_body.read_bytes())),
            self.dir / 'b.bin')
        for tampered in (
            {'base': True, 'target': delta['target'],
             'ranges': delta['ranges'], 'literals': delta['literals']},
            {'base': delta['base'], 'target': True,
             'ranges': delta['ranges'], 'literals': delta['literals']},
        ):
            with self.assertRaises(ValueError):
                _validate_delta_manifest(tampered)


if __name__ == '__main__':
    unittest.main()
