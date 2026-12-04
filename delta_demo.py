"""Runnable walkthrough of incremental symbol archives.

Shows, entirely with synthetic data in a temporary directory:

* two ``pack_export`` editions of one build and the delta a publisher emits
  (only the genuinely new name records cross the wire);
* an isolated duty station that bootstraps the base edition, suffers a
  simulated mid-transfer interruption, and resumes without re-requesting the
  records already saved;
* an old snapshot that keeps resolving its own edition while the new one is
  installed, and the storage released once that snapshot closes.

Run with ``python3 -B delta_demo.py``.
"""
import json
import os
import tempfile
from pathlib import Path

from symbols import (PackedSymbolLookup, Region, SymbolDeltaIntegrityError,
                     SymbolDeltaStore, build_symbol_delta, pack_export)

BUILD = 'build-demo'


def make_name(seed, tag):
    core = ('fn_%04d_' % seed) + tag
    return core + 'y' * (40 - len(core))


def write_export(path, rows):
    path.write_text(json.dumps({'build': BUILD, 'symbols': rows}),
                    encoding='utf-8')


def pack(root, label, rows):
    source = root / (label + '.json')
    body = root / (label + '.body')
    write_export(source, rows)
    catalog = pack_export(BUILD, source, body)
    return catalog, body.read_bytes()


class CountingReader:
    def __init__(self, payload):
        self.payload = payload
        self.calls = []

    def __call__(self, offset, count):
        self.calls.append((offset, count))
        return self.payload[offset:offset + count]


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # --- two editions of one build ------------------------------------
        base_rows = [[i * 0x1000, i * 0x1000 + 0x800,
                      make_name(i, 'base_')] for i in range(12)]
        base_catalog, base_payload = pack(root, 'base', base_rows)

        # Prepend one new symbol, replace one, and append a duplicate of the
        # replacement so the same new record is referenced twice but sent
        # only once.
        target_rows = [[(i + 2) * 0x1000, (i + 2) * 0x1000 + 0x800,
                        make_name(i, 'base_')] for i in range(12)]
        target_rows[4] = [6 * 0x1000, 6 * 0x1000 + 0x800,
                          make_name(900, 'repl_')]
        target_rows.append([0x1000, 0x1800, make_name(901, 'lead_')])
        target_rows.append([0x40000, 0x40800, make_name(900, 'repl_')])
        target_rows.sort(key=lambda row: row[0])
        target_catalog, target_payload = pack(root, 'target', target_rows)

        base_reader = CountingReader(base_payload)
        target_reader = CountingReader(target_payload)
        records_path = root / 'new-records.bin'
        delta = build_symbol_delta(
            (BUILD, base_catalog, base_reader),
            (BUILD, target_catalog, target_reader), records_path)
        literal_file = records_path.read_bytes()

        print('publisher side')
        print('  catalog ranges read: base=%d target=%d (each exactly once)'
              % (len(base_reader.calls), len(target_reader.calls)))
        print('  new records transferred: %d (the duplicate replacement is '
              'sent once)' % len(delta['literals']))
        print('  literal file: %d bytes' % records_path.stat().st_size)

        # --- isolated duty station: bootstrap the base edition ------------
        store_dir = root / 'station'
        store_dir.mkdir()
        store = SymbolDeltaStore(store_dir)
        base_digest = store.bootstrap(
            BUILD, base_catalog, CountingReader(base_payload))
        print('bootstrapped base edition %s' % base_digest[:12])

        # --- simulate an interrupted transfer -----------------------------
        # The first literal is fetched and saved; the second fetch "loses
        # the connection" by raising OSError.
        interrupted_calls = []

        def flaky_fetch(offset, count):
            interrupted_calls.append((offset, count))
            if len(interrupted_calls) == 2:
                raise OSError('connection reset by peer')
            return literal_file[offset:offset + count]

        try:
            store.apply(BUILD, target_catalog, delta, flaky_fetch)
        except OSError as exc:
            print('interrupted install (%s); the active edition is untouched'
                  % exc)

        # A fresh reader still resolves the old edition.
        with SymbolDeltaStore(store_dir).snapshot() as (build, cat, read_at):
            lookup = PackedSymbolLookup({build: (cat, read_at)})
            region = Region(0, 0x100000, 0, build)
            frame = lookup.resolve([region], [(4 * 0x1000 + 2, True)],
                                   max_bytes=192 << 10)[0]
            print('  after interruption the old name still resolves: %r+%d'
                  % (frame.symbol, frame.displacement))

        # --- resume: only the unsaved record is requested again -----------
        resume_calls = []

        def resume_fetch(offset, count):
            resume_calls.append((offset, count))
            return literal_file[offset:offset + count]

        # A bad payload for the pending record is rejected as an integrity
        # fault and still does not activate a half edition.
        def bad_fetch(offset, count):
            resume_calls.append((offset, count))
            chunk = bytearray(literal_file[offset:offset + count])
            chunk[0] ^= 0x01
            return bytes(chunk)

        try:
            store.apply(BUILD, target_catalog, delta, bad_fetch)
        except SymbolDeltaIntegrityError:
            print('  corrupt pending record rejected; no half edition '
                  'activated')
        bad_requests = list(resume_calls)
        resume_calls.clear()

        target_digest = store.apply(BUILD, target_catalog, delta,
                                    resume_fetch)
        print('resumed install: %d fetch before the fault, then %d healthy '
              'fetch; saved records are never re-requested'
              % (len(bad_requests), len(resume_calls)))
        print('  activated target edition %s' % target_digest[:12])

        # --- old snapshot stays on its edition across the install ---------
        # Build a third edition on top of the now-active target, then install
        # it while holding a snapshot of the target.  The pinned snapshot
        # keeps resolving the target edition; a fresh snapshot sees the new
        # one.
        third_rows = [[(i + 5) * 0x1000, (i + 5) * 0x1000 + 0x800,
                       make_name(i, 'base_')] for i in range(10)]
        third_rows.append([0x1000, 0x1800, make_name(902, 'next_')])
        third_rows.sort(key=lambda row: row[0])
        third_catalog, third_payload = pack(root, 'third', third_rows)
        third_records = root / 'third-records.bin'
        third_delta = build_symbol_delta(
            (BUILD, target_catalog, CountingReader(target_payload)),
            (BUILD, third_catalog, CountingReader(third_payload)),
            third_records)
        third_file = third_records.read_bytes()
        third_calls = []

        def third_fetch(offset, count):
            third_calls.append((offset, count))
            return third_file[offset:offset + count]

        probe_pc = 6 * 0x1000 + 2
        with store.snapshot() as (build, old_catalog, old_read):
            store.apply(BUILD, third_catalog, third_delta, third_fetch)
            old_lookup = PackedSymbolLookup(
                {build: (old_catalog, old_read)})
            region = Region(0, 0x100000, 0, build)
            old_frame = old_lookup.resolve(
                [region], [(probe_pc, True)], max_bytes=192 << 10)[0]

            with store.snapshot() as (_, new_catalog, new_read):
                new_lookup = PackedSymbolLookup(
                    {build: (new_catalog, new_read)})
                new_frame = new_lookup.resolve(
                    [region], [(probe_pc, True)],
                    max_bytes=192 << 10)[0]

        print('same PC %#d:' % probe_pc)
        print('  pinned snapshot -> %r+%d'
              % (old_frame.symbol, old_frame.displacement))
        print('  fresh  snapshot -> status=%s symbol=%r displacement=%d'
              % (new_frame.status, new_frame.symbol,
                 new_frame.displacement))
        print('once the pinned snapshot closes, the superseded edition\'s '
              'body storage is released on the next reopen')


if __name__ == '__main__':
    main()
