"""Tests for the three-volume protected archive (protect_archive /
ProtectedSymbolLookup).

The main fixture is the acceptance shape from the task: one real
``pack_export`` build with exactly three 15,903-byte logical ranges, each
holding 31 synthetic 511-byte names.  Several tests cross-check the
planner against an independent brute-force enumerator that only uses the
public ``routes()`` output.
"""
import itertools
import random
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import write_export
from symbols import (
    ProtectedSymbolLookup,
    pack_export,
    protect_archive,
    _protect_place,
)

BUILD = 'prot-3'
NAMES_PER_RANGE = 31
NAME_BYTES = 511
RANGE_LEN = NAMES_PER_RANGE * (2 + NAME_BYTES)  # 15,903


def make_three_fixture(root):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    rows = []
    names = {}
    for i in range(3 * NAMES_PER_RANGE):
        segment, within = divmod(i, NAMES_PER_RANGE)
        prefix = 'seg%d-%02d-' % (segment, within)
        name = prefix + 'x' * (NAME_BYTES - len(prefix))
        assert len(name.encode('utf-8')) == NAME_BYTES
        names[i] = name
        rows.append([i * 10_000, i * 10_000 + 256, name])
    source = root / 'export.json'
    body = root / 'orig.body'
    write_export(source, BUILD, rows)
    catalog = pack_export(BUILD, source, body)
    volumes_dir = root / 'volumes'
    layout = protect_archive(BUILD, catalog, body, volumes_dir)
    (root / 'catalog.bin').write_bytes(catalog)
    (root / 'layout.bin').write_bytes(layout)
    volume_paths = [volumes_dir / ('volume-%d.bin' % v) for v in range(3)]
    payloads = [path.read_bytes() for path in volume_paths]
    return {
        'root': root,
        'catalog': catalog,
        'layout': layout,
        'body': body,
        'source': source,
        'volumes_dir': volumes_dir,
        'volume_paths': volume_paths,
        'payloads': payloads,
        'names': names,
        'body_length': body.stat().st_size,
    }


class LedgerReader:
    """File-backed reader recording every call; can inject one fault."""

    def __init__(self, payload, mode='ok', target=None):
        self.payload = payload
        self.mode = mode
        self.target = target  # (offset, count)
        self.calls = []

    def __call__(self, offset, count):
        self.calls.append((offset, count))
        if self.target is not None and (offset, count) == self.target:
            if self.mode == 'short':
                return self.payload[offset:offset + count - 1]
            if self.mode == 'bad':
                chunk = bytearray(self.payload[offset:offset + count])
                chunk[0] ^= 0xFF
                return bytes(chunk)
            if self.mode == 'oserror':
                raise OSError('volume read failed')
        return self.payload[offset:offset + count]


def file_readers(fixture, fault=None):
    readers = []
    for v in range(3):
        mode, target = fault if fault else ('ok', None)
        readers.append(LedgerReader(fixture['payloads'][v], mode, target))
    return readers


def reader_bytes(readers):
    return [sum(count for _offset, count in r.calls) if r is not None else 0
            for r in readers]


def reference_plan(lookup, requests, readers, limits):
    """Literal independent enumeration using only public ``routes()``."""
    n = len(requests)
    info = []
    for offset, critical in requests:
        routes = lookup.routes(offset)
        if not routes:
            info.append(('gap', None, critical, ()))
            continue
        online = tuple(path for path in routes
                        if all(readers[frag[0]] is not None for frag in path))
        if not online:
            info.append(('unavailable', routes, critical, ()))
        else:
            info.append(('candidate', routes, critical, online))
    candidate_positions = [p for p, row in enumerate(info)
                          if row[0] == 'candidate']
    best = None
    for mask in range(1 << len(candidate_positions)):
        selected = [candidate_positions[i]
                    for i in range(len(candidate_positions))
                    if (mask >> i) & 1]
        bits = tuple(1 if p in selected else 0 for p in range(n))
        select_key = (sum(info[p][2] for p in selected), len(selected), bits)
        if not selected:
            if best is None or select_key > best[0]:
                best = (select_key, (0, ()), selected, [0, 0, 0])
            continue
        groups = []
        group_index = {}
        for position in selected:
            key = info[position][1]  # the published route tuple identifies range
            if key not in group_index:
                group_index[key] = len(groups)
                groups.append(info[position][3])
        best_alloc = None
        for assignment in itertools.product(*groups):
            ledger = [0, 0, 0]
            seen = set()
            for path in assignment:
                for identity in path:
                    if identity not in seen:
                        seen.add(identity)
                        ledger[identity[0]] += identity[2]
            if any(ledger[v] > limits[v] for v in range(3)):
                continue
            alloc_key = (sum(ledger), tuple(sorted(seen)))
            if best_alloc is None or alloc_key < best_alloc[0]:
                best_alloc = (alloc_key, ledger, tuple(sorted(seen)))
        if best_alloc is None:
            continue
        candidate_best = (select_key, best_alloc[0], selected, best_alloc[1])
        if best is None or select_key > best[0]:
            best = candidate_best
    _select_key, alloc_key, selected, ledger = best
    expected = []
    selected_set = set(selected)
    for position, row in enumerate(info):
        kind = row[0]
        if kind == 'gap':
            expected.append('symbol gap')
        elif kind == 'unavailable':
            expected.append('symbols unavailable')
        elif position in selected_set:
            expected.append('resolved')
        else:
            expected.append('over budget')
    return expected, ledger, selected


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.fx = make_three_fixture(cls.root / 'fx')

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def lookup(self):
        return ProtectedSymbolLookup(BUILD, self.fx['catalog'],
                                     self.fx['layout'])

    def test_size_bounds_and_layout_bindings(self):
        fx = self.fx
        n_body = fx['body_length']
        cap = (2 * (n_body + RANGE_LEN) + 2) // 3
        sizes = [p.stat().st_size for p in fx['volume_paths']]
        self.assertEqual(n_body, 3 * RANGE_LEN)
        self.assertEqual(RANGE_LEN, 15_903)
        self.assertEqual(cap, 42_408)
        for size in sizes:
            self.assertLessEqual(size, cap)
        self.assertLessEqual(sum(sizes), 2 * n_body)
        self.assertEqual(sum(sizes), 95_418)
        self.assertLessEqual(len(fx['layout']), 2 << 20)
        self.assertEqual(sorted(p.name for p in fx['volumes_dir'].iterdir()),
                         ['volume-0.bin', 'volume-1.bin', 'volume-2.bin'])
        lookup = self.lookup()
        self.assertEqual(lookup.volume_lengths, tuple(sizes))

    def test_routes_cover_every_pair_and_gap(self):
        lookup = self.lookup()
        for symbol_index in (0, 31, 32, 62, 63, 92):
            offset = symbol_index * 10_000 + 123
            routes = lookup.routes(offset)
            self.assertEqual(len(routes), 3)
            for path in routes:
                self.assertIn(len(path), (1, 2))
                volumes = {frag[0] for frag in path}
                self.assertEqual(len(volumes), len(path))
                self.assertEqual(sum(frag[2] for frag in path), RANGE_LEN)
                for volume, _offset, count in path:
                    self.assertGreaterEqual(_offset, 0)
                    self.assertLessEqual(count, 16_384)
                    self.assertLessEqual(_offset + count,
                                         lookup.volume_lengths[volume])
            # Any single volume offline leaves one usable path.
            for offline in range(3):
                self.assertTrue(any(
                    all(frag[0] != offline for frag in path)
                    for path in routes))
        self.assertEqual(lookup.routes(500), ())
        self.assertEqual(lookup.routes(2 ** 64 - 1), ())

    def test_all_three_ranges_resolve_without_body_or_json(self):
        # The fixture keeps catalog/layout/volumes only; the lookup never
        # receives the body path or export JSON.
        lookup = self.lookup()
        readers = file_readers(self.fx)
        requests = [(i * 10_000 + 123, True) for i in (0, 36, 72)]
        frames = lookup.resolve(requests, readers=readers,
                                byte_limits=(196_608,) * 3)
        for request, frame, symbol_index in zip(
                requests, frames, (0, 36, 72)):
            self.assertEqual(frame[0], 'resolved')
            self.assertEqual(frame[1], self.fx['names'][symbol_index])
            self.assertEqual(frame[2], 123)
            self.assertEqual(len(frame), 3)

    def test_each_single_volume_offline_delivers_all_ranges(self):
        lookup = self.lookup()
        requests = [(123, True), (360_123, True), (720_123, True)]
        expected_names = [self.fx['names'][0], self.fx['names'][36],
                          self.fx['names'][72]]
        for offline in range(3):
            readers = file_readers(self.fx)
            readers[offline] = None
            frames = lookup.resolve(requests, readers=readers,
                                    byte_limits=(196_608,) * 3)
            self.assertEqual([f[0] for f in frames], ['resolved'] * 3,
                             'offline volume %d' % offline)
            self.assertEqual([f[1] for f in frames], expected_names)
            self.assertEqual([f[2] for f in frames], [123] * 3)
            # The actual per-volume ledger must respect the high quotas and
            # match the unique surviving pair paths.
            ledger = reader_bytes(readers)
            self.assertTrue(all(ledger[v] <= 196_608 for v in range(3)))
            self.assertEqual(ledger[offline], 0)

    MAIN_BATCH = [
        (123, True),       # 0 R0 critical
        (360_123, True),   # 1 R1 critical
        (720_123, True),   # 2 R2 critical
        (123, False),      # 3 R0 repeat
        (70_123, False),    # 4 R0 different symbol (index 7)
        (510_123, False),   # 5 R1 different symbol (index 51)
        (870_123, False),   # 6 R2 different symbol (index 87)
        (500, False),      # 7 catalog gap
    ]

    def test_quota_group_balanced(self):
        lookup = self.lookup()
        readers = file_readers(self.fx)
        readers[2] = None  # volume 2 declared offline
        limits = (15_904, 15_904, 0)
        frames = lookup.resolve(self.MAIN_BATCH, readers=readers,
                                byte_limits=limits)
        statuses = [f[0] for f in frames]
        self.assertEqual(statuses, [
            'resolved', 'resolved', 'over budget',
            'resolved', 'resolved', 'resolved',
            'over budget', 'symbol gap'])
        # Positions 0 and 3 are the same symbol (index 0); position 4 is
        # the seventh symbol of the same first range (index 7).
        self.assertEqual(frames[0][1], self.fx['names'][0])
        self.assertEqual(frames[3][1], self.fx['names'][0])
        self.assertEqual(frames[4][1], self.fx['names'][7])
        self.assertEqual(frames[1][1], self.fx['names'][36])
        self.assertEqual(frames[5][1], self.fx['names'][51])
        ledger = reader_bytes(readers)
        self.assertEqual(ledger, [15_902, 15_904, 0])
        for v in range(3):
            self.assertLessEqual(ledger[v], limits[v])
        # Independent public-routes enumeration agrees exactly.
        ref_status, ref_ledger, selected = reference_plan(
            lookup, self.MAIN_BATCH, readers, limits)
        self.assertEqual(statuses, ref_status)
        self.assertEqual(ledger, list(ref_ledger))
        self.assertEqual(set(selected), {0, 1, 3, 4, 5})

    def test_quota_group_concentrated_and_order_tie_variant(self):
        lookup = self.lookup()
        limits = (7_952, 23_856, 0)
        readers = file_readers(self.fx)
        readers[2] = None
        frames = lookup.resolve(self.MAIN_BATCH, readers=readers,
                                byte_limits=limits)
        statuses = [f[0] for f in frames]
        self.assertEqual(statuses, [
            'resolved', 'over budget', 'over budget',
            'resolved', 'resolved', 'over budget',
            'over budget', 'symbol gap'])
        ledger = reader_bytes(readers)
        self.assertEqual(ledger, [7_951, 7_952, 0])
        for v in range(3):
            self.assertLessEqual(ledger[v], limits[v])
        ref_status, ref_ledger, selected = reference_plan(
            lookup, self.MAIN_BATCH, readers, limits)
        self.assertEqual(statuses, ref_status)
        self.assertEqual(ledger, list(ref_ledger))
        self.assertEqual(set(selected), {0, 3, 4})

        # Two ranges individually deliverable but mutually exclusive under
        # the 7952 volume-0 quota; request order breaks the equal objective.
        batch_a = [(360_123, True), (720_123, True)]  # R1 then R2
        batch_b = [(720_123, True), (360_123, True)]  # R2 then R1
        for batch, winner_index, expected_ledger in (
                (batch_a, 0, [7_951, 7_952, 0]),
                (batch_b, 0, [7_952, 7_951, 0])):
            rds = file_readers(self.fx)
            rds[2] = None
            out = lookup.resolve(batch, readers=rds, byte_limits=limits)
            self.assertEqual([f[0] for f in out],
                             ['resolved' if i == winner_index
                              else 'over budget' for i in range(2)])
            self.assertTrue(out[winner_index][1])
            self.assertEqual(reader_bytes(rds), expected_ledger)
            ref, ref_led, sel = reference_plan(lookup, batch, rds, limits)
            self.assertEqual([f[0] for f in out], ref)
            self.assertEqual(reader_bytes(rds), list(ref_led))

    def test_brute_force_matches_random_batches(self):
        lookup = self.lookup()
        rng = random.Random(20261202)
        offsets = [i * 10_000 + 123 for i in range(93)]
        offsets += [70_500, 360_500, 720_500, 9_999]  # gaps
        for trial in range(40):
            batch = [(rng.choice(offsets), rng.choice([True, False]))
                     for _ in range(rng.randint(1, 12))]
            offline = rng.choice([(), (0,), (1,), (2,), (0, 1), (0, 2),
                                  (1, 2)])
            limits = tuple(rng.choice([0, 1, 7_951, 7_952, 15_903, 15_904,
                                       23_856, 196_608]) for _ in range(3))
            readers = file_readers(self.fx)
            for v in offline:
                readers[v] = None
            frames = lookup.resolve(batch, readers=readers,
                                    byte_limits=limits)
            ref_status, ref_ledger, _selected = reference_plan(
                lookup, batch, readers, limits)
            self.assertEqual([f[0] for f in frames], ref_status,
                             (trial, batch, offline, limits, frames, ref_status))
            # Healthy readers: every selected fragment is read exactly once;
            # actual request byte ledger equals the enumerator ledger.
            self.assertEqual(reader_bytes(readers), list(ref_ledger),
                             (trial, reader_bytes(readers), ref_ledger))
            # Resolved frames carry the exact name and displacement.
            for request, frame in zip(batch, frames):
                offset, _crit = request
                if frame[0] == 'resolved':
                    index = None
                    for i in range(93):
                        if i * 10_000 <= offset < i * 10_000 + 256:
                            index = i
                            break
                    self.assertIsNotNone(index)
                    self.assertEqual(frame[1], self.fx['names'][index])
                    self.assertEqual(frame[2], offset - index * 10_000)
                else:
                    self.assertEqual(frame[1], '')
                    self.assertEqual(frame[2], 0)

    def test_fragment_faults_isolate_range_and_keep_selection(self):
        lookup = self.lookup()
        limits = (15_904, 15_904, 0)
        # Healthy Q1 run establishes the actual read ledger and target.
        healthy = file_readers(self.fx)
        healthy[2] = None
        healthy_frames = lookup.resolve(self.MAIN_BATCH, readers=healthy,
                                         byte_limits=limits)
        self.assertEqual([f[0] for f in healthy_frames], [
            'resolved', 'resolved', 'over budget',
            'resolved', 'resolved', 'resolved',
            'over budget', 'symbol gap'])
        target_volume = 0
        target = healthy[target_volume].calls[0]
        self.assertEqual(target, (0, 7_951))

        expected_status = [
            'symbols unavailable', 'resolved', 'over budget',
            'symbols unavailable', 'symbols unavailable', 'resolved',
            'over budget', 'symbol gap']
        for mode in ('short', 'bad', 'oserror'):
            readers = file_readers(self.fx)
            readers[2] = None
            readers[target_volume] = LedgerReader(
                self.fx['payloads'][target_volume], mode, target)
            frames = lookup.resolve(self.MAIN_BATCH, readers=readers,
                                   byte_limits=limits)
            self.assertEqual([f[0] for f in frames], expected_status, mode)
            # Other selected range keeps its exact names.
            self.assertEqual(frames[1][1], self.fx['names'][36])
            self.assertEqual(frames[5][1], self.fx['names'][51])
            # The failed request was still issued and billed at full count.
            self.assertIn(target, readers[target_volume].calls)
            self.assertEqual(
                sum(c for _o, c in readers[target_volume].calls),
                7_951 + 7_951)  # faulted R0 fragment plus R1's vol0 fragment
            # The damaged range's second fragment (vol1 offset 0, count 7952)
            # is not attempted after the first fragment fails; R1's own vol1
            # fragment at offset 7952 still is.
            self.assertNotIn((0, 7_952), readers[1].calls)
            self.assertEqual(readers[1].calls, [(7_952, 7_952)])

        # Removing the fault restores the healthy result.
        restored = file_readers(self.fx)
        restored[2] = None
        frames = lookup.resolve(self.MAIN_BATCH, readers=restored,
                               byte_limits=limits)
        self.assertEqual([f[0] for f in frames],
                         [f[0] for f in healthy_frames])
        self.assertEqual([f[1] for f in frames],
                         [f[1] for f in healthy_frames])

    def test_only_one_volume_online_has_no_path(self):
        lookup = self.lookup()
        batch = [(123, True), (360_123, True), (720_123, True), (500, False)]
        for online in range(3):
            readers = [None, None, None]
            readers[online] = LedgerReader(self.fx['payloads'][online])
            frames = lookup.resolve(batch, readers=readers,
                                   byte_limits=(196_608,) * 3)
            self.assertEqual([f[0] for f in frames],
                             ['symbols unavailable'] * 3 + ['symbol gap'])
            ref_status, _ledger, _sel = reference_plan(
                lookup, batch, readers, (196_608,) * 3)
            self.assertEqual([f[0] for f in frames], ref_status)

    def test_corrupt_source_body_rejected_and_directory_absent(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            fx = make_three_fixture(root / 'good')
            corrupted = root / 'corrupt.body'
            data = bytearray(fx['body'].read_bytes())
            data[10_000] ^= 0xFF
            corrupted.write_bytes(bytes(data))
            dest = root / 'new-volumes'
            with self.assertRaises(ValueError):
                protect_archive(BUILD, fx['catalog'], corrupted, dest)
            self.assertFalse(dest.exists())
            self.assertEqual(list(root.glob('*.tmp')), [])
            # Truncation is rejected as a length/tiling mismatch too.
            truncated = root / 'trunc.body'
            truncated.write_bytes(fx['body'].read_bytes()[:-10])
            dest2 = root / 'new-volumes-2'
            with self.assertRaises(ValueError):
                protect_archive(BUILD, fx['catalog'], truncated, dest2)
            self.assertFalse(dest2.exists())

    def test_existing_destination_is_preserved(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            fx = make_three_fixture(root / 'fx')
            dest = root / 'taken'
            dest.mkdir()
            sentinel = dest / 'keep.txt'
            sentinel.write_bytes(b'preserve me')
            with self.assertRaises(ValueError):
                protect_archive(BUILD, fx['catalog'], fx['body'], dest)
            self.assertEqual(sentinel.read_bytes(), b'preserve me')
            self.assertEqual([p.name for p in dest.iterdir()], ['keep.txt'])

    def test_mismatched_catalog_build_and_tampered_layout(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            fx = make_three_fixture(root / 'fx')
            lookup = self.lookup()
            # Same build name, different catalog.
            other_source = root / 'other.json'
            other_body = root / 'other.body'
            write_export(other_source, BUILD,
                         [[0, 16, 'totally-different'], [100, 120, 'x']])
            other_catalog = pack_export(BUILD, other_source, other_body)
            with self.assertRaises(ValueError):
                ProtectedSymbolLookup(BUILD, other_catalog, fx['layout'])
            # Wrong build identity against this catalog/layout.
            with self.assertRaises(ValueError):
                ProtectedSymbolLookup('other-build', fx['catalog'],
                                      fx['layout'])
            # Tampered layout: flip a byte of the header's catalog binding
            # digest -> the layout no longer binds this catalog.
            tampered = bytearray(fx['layout'])
            tampered[20] ^= 0xFF  # inside the 32-byte catalog digest field
            with self.assertRaises(ValueError):
                ProtectedSymbolLookup(BUILD, fx['catalog'], bytes(tampered))
            # Flipping the stored build identity is a build mismatch.
            tampered_build = bytearray(fx['layout'])
            tampered_build[52] ^= 0x01  # first build byte ('p' -> 'q')
            with self.assertRaises(ValueError):
                ProtectedSymbolLookup(BUILD, fx['catalog'],
                                      bytes(tampered_build))
            for bad in (b'', b'SYMPROT1', b'not a layout at all' * 4,
                        fx['layout'] + b'\x00'):
                with self.assertRaises(ValueError):
                    ProtectedSymbolLookup(BUILD, fx['catalog'], bad)
            # The original lookup still works.
            routes = lookup.routes(123)
            self.assertEqual(len(routes), 3)
            self.assertTrue(all(frag[0] in (0, 1, 2)
                                for path in routes for frag in path))

    def test_input_validation_before_any_reader_call(self):
        lookup = self.lookup()
        calls = []

        def reader(offset, count):
            calls.append((offset, count))
            return self.fx['payloads'][0][offset:offset + count]

        good_readers = [reader, reader, reader]
        good_limits = (196_608, 196_608, 196_608)
        bad_batches = [
            [],
            [(123, True)] * 13,
            [(123, 1)],
            [(True, True)],
            [(2 ** 64, True)],
            [(123, 'yes')],
            [(123, True, 'extra')],
        ]
        for batch in bad_batches:
            with self.assertRaises(ValueError):
                lookup.resolve(batch, readers=good_readers,
                               byte_limits=good_limits)
        bad_reader_sets = [
            [reader, reader],
            [reader, reader, reader, reader],
            [reader, 123, reader],
            ['not-callable', None, None],
        ]
        for readers in bad_reader_sets:
            with self.assertRaises(ValueError):
                lookup.resolve([(123, True)], readers=readers,
                               byte_limits=good_limits)
        bad_limits = [
            [1, 2],
            [1, 2, 3, 4],
            [True, 0, 0],
            [0, -1, 0],
            [0, 192 * 1024 + 1, 0],
            [1.0, 2, 3],
            ['0', 0, 0],
        ]
        for limits in bad_limits:
            with self.assertRaises(ValueError):
                lookup.resolve([(123, True)], readers=good_readers,
                               byte_limits=limits)
        self.assertEqual(calls, [])
        # Boolean image offset is rejected as an integer.
        with self.assertRaises(ValueError):
            lookup.routes(True)


class EmptyAndLargeArchiveTests(unittest.TestCase):
    def test_empty_archive_three_empty_volumes(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            source = root / 'empty.json'
            body = root / 'empty.body'
            write_export(source, 'empty-1', [])
            catalog = pack_export('empty-1', source, body)
            self.assertEqual(body.stat().st_size, 0)
            dest = root / 'vols'
            layout = protect_archive('empty-1', catalog, body, dest)
            sizes = [p.stat().st_size for p in sorted(dest.glob('volume-*.bin'))]
            self.assertEqual(sizes, [0, 0, 0])
            self.assertLessEqual(len(layout), 2 << 20)
            lookup = ProtectedSymbolLookup('empty-1', catalog, layout)
            self.assertEqual(lookup.routes(0), ())
            calls = []

            def reader(offset, count):
                calls.append((offset, count))
                return b''

            frames = lookup.resolve([(0, True), (2 ** 63, False)],
                                     readers=[reader, None, None],
                                     byte_limits=(0, 0, 0))
            self.assertEqual(frames, (('symbol gap', '', 0),
                                     ('symbol gap', '', 0)))
            self.assertEqual(calls, [])

    def test_65536_symbols_size_bounds_and_far_ranges(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            build = 'big-protected'
            symbols = 65_536
            rows = [[i * 600, i * 600 + 400,
                     ('sym_%05d_' % i) + 'x' * 240]
                    for i in range(symbols)]
            source = root / 'big.json'
            body = root / 'big.body'
            write_export(source, build, rows)
            catalog = pack_export(build, source, body)
            n_body = body.stat().st_size
            self.assertLessEqual(len(catalog), 1 << 20)
            dest = root / 'big-vols'
            layout = protect_archive(build, catalog, body, dest)
            sizes = [p.stat().st_size for p in
                     sorted(dest.glob('volume-*.bin'))]
            longest = 16_380
            cap = (2 * (n_body + longest) + 2) // 3
            self.assertLessEqual(sum(sizes), 2 * n_body)
            for size in sizes:
                self.assertLessEqual(size, cap)
            self.assertLessEqual(len(layout), 2 << 20)

            payloads = [p.read_bytes() for p in
                        sorted(dest.glob('volume-*.bin'))]
            lookup = ProtectedSymbolLookup(build, catalog, layout)
            pcs = [i * 600 + 100 for i in
                   (0, 1, 500, 1000, 20_000, 40_000, 60_000, 65_535)]
            readers = [LedgerReader(payloads[v]) for v in range(3)]
            readers[2] = None  # one volume offline
            frames = lookup.resolve([(pc, False) for pc in pcs],
                                    readers=readers,
                                    byte_limits=(196_608,) * 3)
            for pc, frame, index in zip(pcs, frames,
                                        (0, 1, 500, 1000, 20_000, 40_000,
                                         60_000, 65_535)):
                self.assertEqual(frame[0], 'resolved')
                self.assertEqual(frame[1],
                                 ('sym_%05d_' % index) + 'x' * 240)
                self.assertEqual(frame[2], 100)
            ledger = reader_bytes(readers)
            for reader in readers:
                if reader is None:
                    continue
                for _offset, count in reader.calls:
                    self.assertLessEqual(count, 16_384)
            ref_status, ref_ledger, selected = reference_plan(
                lookup, [(pc, False) for pc in pcs], readers,
                (196_608,) * 3)
            self.assertEqual([f[0] for f in frames], ref_status)
            self.assertEqual(ledger, list(ref_ledger))
            self.assertEqual(len(selected), len(pcs))
            # Every request actually hit exactly the two surviving volumes.
            self.assertEqual(ledger[2], 0)
            self.assertTrue(ledger[0] > 0 and ledger[1] > 0)

    def test_placement_greedy_always_meets_cap(self):
        rng = random.Random(99)
        for _ in range(300):
            count = rng.randint(0, 400)
            lengths = [rng.randint(1, 16_384) for _ in range(count)]
            perm, loads = _protect_place(lengths)
            n_total = sum(lengths)
            longest = max(lengths, default=0)
            cap = (2 * (n_total + longest) + 2) // 3
            self.assertEqual(sum(loads), 2 * n_total)
            self.assertLessEqual(max(loads), cap)
            self.assertEqual(len(perm), count)


if __name__ == '__main__':
    unittest.main(verbosity=2)
