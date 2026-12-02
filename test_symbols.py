import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import EXPECTED, exercise, write_export
from symbols import Frame, PackedSymbolLookup, Region, SymbolLookup, pack_export


class SymbolTests(unittest.TestCase):
    def test_exact_build_and_interval_boundaries(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(exercise(Path(tmp)), EXPECTED)

    def test_ambiguous_export_does_not_affect_other_builds(self):
        with TemporaryDirectory() as tmp:
            a, b = Path(tmp) / 'a', Path(tmp) / 'b'
            write_export(a, 'a', [(0, 8, 'one'), (4, 10, 'two')])
            write_export(b, 'b', [(0, 4, 'other')])
            index = SymbolLookup({'a': a, 'b': b})
            self.assertEqual(index.resolve([Region(10, 20, 0, 'a'), Region(20, 24, 0, 'b')], [15, 23]),
                             (Frame(15, 'symbols unavailable', 'a'), Frame(23, 'resolved', 'b', 'other', 3)))


def pack(directory, build, rows):
    source = Path(directory) / (build + '.json')
    destination = Path(directory) / (build + '.body')
    write_export(source, build, rows)
    catalog = pack_export(build, source, destination)
    return catalog, destination


class Reader:
    """A body reader that records every read and can corrupt one range."""

    def __init__(self, path, mode='ok', bad_range=None):
        self.payload = Path(path).read_bytes()
        self.mode = mode
        self.bad_range = bad_range
        self.calls = []

    def __call__(self, offset, count):
        self.calls.append((offset, count))
        if self.bad_range is not None and (offset, count) == self.bad_range:
            if self.mode == 'short':
                return self.payload[offset:offset + count - 1]
            if self.mode == 'bad':
                chunk = bytearray(self.payload[offset:offset + count])
                chunk[0] ^= 0xFF
                return bytes(chunk)
            if self.mode == 'oserror':
                raise OSError('body read failed')
        return self.payload[offset:offset + count]


def lookup_reader(path):
    return lambda offset, count: Path(path).read_bytes()[offset:offset + count]


class PackExportTests(unittest.TestCase):
    def test_wrong_build_and_overlap_preserve_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / 'existing.body'
            destination.write_bytes(b'original')
            source = Path(tmp) / 'export.json'
            write_export(source, 'other', [[0, 4, 'x']])
            with self.assertRaises(ValueError):
                pack_export('build-a', source, destination)
            self.assertEqual(destination.read_bytes(), b'original')
            write_export(source, 'build-a', [[0, 8, 'a'], [4, 10, 'b']])
            with self.assertRaises(ValueError):
                pack_export('build-a', source, destination)
            self.assertEqual(destination.read_bytes(), b'original')
            self.assertEqual([p.name for p in Path(tmp).glob('*.tmp')], [])

    def test_invalid_symbol_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / 's.json'
            destination = Path(tmp) / 'd.body'
            for rows in ([[True, 4, 'n']], [[0, 4, '']], [[0, 4, 'a' * 513]],
                         [[0, 4, 'n'], [3, 5, 'm']], [[0, 4, 'n'], [2, 6, 'm']]):
                write_export(source, 'build-a', rows)
                with self.assertRaises(ValueError):
                    pack_export('build-a', source, destination)
            self.assertFalse(destination.exists())
            with self.assertRaises(ValueError):
                pack_export('bad build!', source, destination)

    def test_unicode_names_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            catalog, body = pack(tmp, 'uni-1', [[0, 4, 'café'], [10, 20, '日本語']])
            index = PackedSymbolLookup({'uni-1': (catalog, lookup_reader(body))})
            frames = index.resolve([Region(1000, 2000, 0, 'uni-1')],
                                   [(1002, True), (1012, False)], max_bytes=192 << 10)
            self.assertEqual([f.symbol for f in frames], ['café', '日本語'])

    def test_rows_may_arrive_out_of_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            catalog, body = pack(tmp, 'build-a',
                                 [[100, 120, 'beta'], [0, 16, 'alpha'], [40, 60, 'gamma']])
            index = PackedSymbolLookup({'build-a': (catalog, lookup_reader(body))})
            region = Region(0x1000, 0x1100, 0, 'build-a')
            frames = index.resolve([region], [(0x1006, True), (0x102a, False),
                                               (0x1069, False)], max_bytes=192 << 10)
            self.assertEqual([(f.symbol, f.displacement) for f in frames],
                             [('alpha', 6), ('gamma', 2), ('beta', 5)])

    def test_empty_export_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            catalog, body = pack(tmp, 'build-a', [])
            index = PackedSymbolLookup({'build-a': (catalog, lookup_reader(body))})
            self.assertEqual(index.dependencies('build-a', 0), ())
            self.assertEqual(index.resolve((Region(0x1000, 0x2000, 0, 'build-a'),),
                                           [(0x1005, True)], max_bytes=0),
                             (Frame(0x1005, 'symbol gap', 'build-a'),))


class DependenciesTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.dir = Path(self.root.name)
        self.catalog, self.body = pack(self.dir, 'build-a',
                                       [[0, 16, 'alpha'], [100, 120, 'beta']])
        self.reader = lookup_reader(self.body)
        self.index = PackedSymbolLookup({'build-a': (self.catalog, self.reader)})

    def tearDown(self):
        self.root.cleanup()

    def test_ranges_and_gaps(self):
        self.assertEqual(self.index.dependencies('build-a', 5)[0][0], 0)
        self.assertEqual(self.index.dependencies('build-a', 50), ())
        self.assertEqual(self.index.dependencies('build-a', 500), ())
        self.assertEqual(self.index.dependencies('build-a', 2 ** 32), ())

    def test_missing_and_misregistered_build(self):
        self.assertIsNone(self.index.dependencies('build-b', 5))
        other = PackedSymbolLookup({'build-b': (self.catalog, self.reader)})
        self.assertIsNone(other.dependencies('build-b', 5))
        self.assertIsNone(other.dependencies('build-b', 5))

    def test_invalid_arguments(self):
        for build in ('', 'bad build!', 'a' * 65, 3):
            with self.assertRaises(ValueError):
                self.index.dependencies(build, 0)
        for offset in (-1, True, '5', 1.0):
            with self.assertRaises(ValueError):
                self.index.dependencies('build-a', offset)


class ResolveTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.dir = Path(self.root.name)
        self.catalogs = {}
        self.bodies = {}
        self.readers = {}

    def tearDown(self):
        self.root.cleanup()

    def add(self, build, rows):
        catalog, body = pack(self.dir, build, rows)
        self.catalogs[build] = catalog
        self.bodies[build] = body
        self.readers[build] = Reader(body)
        return body

    def index(self, builds=None):
        builds = builds or list(self.catalogs)
        return PackedSymbolLookup({build: (self.catalogs[build], self.readers[build])
                                   for build in builds})

    def test_critical_subset_and_single_read(self):
        self.add('build-a', [[0, 16, 'alpha_a']])
        self.add('build-b', [[0, 16, 'alpha_b'], [100, 200, 'beta_b']])
        self.add('build-c', [[0, 16, 'alpha_c']])
        regions = (Region(0x1000, 0x2000, 0, 'build-a'),
                   Region(0x2000, 0x3000, 0, 'build-b'),
                   Region(0x3000, 0x4000, 0, 'build-c'))
        requests = [(0x1005, True), (0x2005, True), (0x2005, False), (0x2005, False),
                    (0x3005, True), (0x3005, True)]
        index = self.index()
        # Exactly enough for build-c plus one of build-a / build-b.
        frames = index.resolve(regions, requests, max_bytes=32)
        statuses = {(f.pc, f.build): f.status for f in frames}
        self.assertEqual(statuses[(0x3005, 'build-c')], 'resolved')
        self.assertEqual(statuses[(0x2005, 'build-b')], 'resolved')
        self.assertEqual(statuses[(0x1005, 'build-a')], 'over budget')
        self.assertEqual(self.readers['build-a'].calls, [])
        self.assertEqual(len(self.readers['build-b'].calls), 1)
        self.assertEqual(len(self.readers['build-c'].calls), 1)
        frames = index.resolve(regions, requests, max_bytes=192 << 10)
        self.assertEqual([f.symbol for f in frames],
                         ['alpha_a', 'alpha_b', 'alpha_b', 'alpha_b', 'alpha_c', 'alpha_c'])
        self.assertEqual([f.displacement for f in frames], [5] * 6)

    def test_same_pc_under_different_builds(self):
        self.add('build-a', [[0, 16, 'alpha_a']])
        self.add('build-b', [[0, 16, 'alpha_b']])
        regions = (Region(0x1000, 0x2000, 0, 'build-a'),
                   Region(0x2000, 0x3000, 0, 'build-b'))
        frames = self.index().resolve(regions, [(0x1005, True), (0x2005, True)],
                                      max_bytes=192 << 10)
        self.assertEqual([(f.build, f.symbol) for f in frames],
                         [('build-a', 'alpha_a'), ('build-b', 'alpha_b')])

    def test_original_position_breaks_tie(self):
        self.add('build-a', [[0, 16, 'alpha_a']])
        self.add('build-b', [[0, 16, 'alpha_b']])
        regions = (Region(0x1000, 0x2000, 0, 'build-a'),
                   Region(0x2000, 0x3000, 0, 'build-b'))
        index = self.index()
        # One critical each (equal), both cost a single range: position wins.
        frames = index.resolve(regions, [(0x2005, True), (0x1005, True)], max_bytes=17)
        self.assertEqual([f.status for f in frames], ['resolved', 'over budget'])
        self.assertEqual(self.readers['build-a'].calls, [])

    def test_critical_beats_more_noncritical(self):
        self.add('build-a', [[0, 16, 'alpha_a']])
        self.add('build-b', [[0, 16, 'alpha_b']])
        regions = (Region(0x1000, 0x2000, 0, 'build-a'),
                   Region(0x2000, 0x3000, 0, 'build-b'))
        index = self.index()
        small = index.dependencies('build-a', 5)[0][1]
        frames = index.resolve(regions,
                               [(0x1005, True), (0x2005, False), (0x2005, False)],
                               max_bytes=small)
        self.assertEqual([f.status for f in frames], ['resolved', 'over budget', 'over budget'])

    def test_unmapped_gap_and_unavailable_are_free(self):
        catalog, body = pack(self.dir, 'build-a',
                             [[0, 16, 'alpha'], [100, 120, 'beta'], [130, 140, 'gamma']])
        manual = PackedSymbolLookup({'build-a': (catalog, lookup_reader(body))})
        regions = (Region(0x1000, 0x2000, 0, 'build-a'),)
        frames = manual.resolve(regions, [(0x9000, True), (0x1000 + 125, True)],
                                max_bytes=0)
        self.assertEqual([(f.status, f.build) for f in frames],
                         [('unmapped', ''), ('symbol gap', 'build-a')])
        misregistered = PackedSymbolLookup({'build-z': (catalog, lookup_reader(body))})
        frames = misregistered.resolve((Region(0x1000, 0x2000, 0, 'build-z'),),
                                       [(0x1005, True)], max_bytes=0)
        self.assertEqual(frames, (Frame(0x1005, 'symbols unavailable', 'build-z'),))

    def test_corruption_is_isolated_and_recoverable(self):
        self.add('build-a', [[0, 16, 'alpha_a']])
        self.add('build-b', [[0, 16, 'b_one'], [20, 36, 'b_two'], [40, 60, 'b_three']])
        self.add('build-c', [[0, 16, 'alpha_c'], [100, 200, 'beta_c']])
        regions = (Region(0x1000, 0x2000, 0, 'build-a'),
                   Region(0x2000, 0x3000, 0, 'build-b'),
                   Region(0x3000, 0x4000, 0, 'build-c'))
        requests = [(0x2005, True), (0x2019, False), (0x202d, False),
                    (0x3005, True), (0x3000 + 60, False), (0x1005, True)]
        bad_key = self.index().dependencies('build-b', 5)[0]
        for mode in ('short', 'bad', 'oserror'):
            reader = Reader(self.bodies['build-b'], mode, bad_key)
            self.readers['build-b'] = reader
            frames = self.index().resolve(regions, requests, max_bytes=192 << 10)
            self.assertEqual([f.status for f in frames[:3]],
                             ['symbols unavailable'] * 3)
            self.assertEqual(frames[3].status, 'resolved')
            self.assertEqual(frames[4].status, 'symbol gap')
            self.assertEqual(frames[5], Frame(0x1005, 'resolved', 'build-a', 'alpha_a', 5))
            self.assertEqual(reader.calls, [bad_key])
            self.assertEqual(self.index().dependencies('build-b', 5), (bad_key,))
        self.readers['build-b'] = Reader(self.bodies['build-b'])
        frames = self.index().resolve(regions, requests, max_bytes=192 << 10)
        self.assertEqual([f.status for f in frames[:3]], ['resolved'] * 3)

    def test_over_budget_frames_do_not_return_after_a_bad_read(self):
        self.add('build-a', [[0, 16, 'alpha_a']])
        self.add('build-b', [[0, 16, 'alpha_b']])
        regions = (Region(0x1000, 0x2000, 0, 'build-a'),
                   Region(0x2000, 0x3000, 0, 'build-b'))
        self.readers['build-b'] = Reader(self.bodies['build-b'], 'bad', (0, 16))
        frames = self.index().resolve(regions, [(0x1005, True), (0x2005, True)],
                                      max_bytes=16)
        self.assertEqual([f.status for f in frames], ['resolved', 'over budget'])

    def test_real_gap_between_symbols(self):
        catalog, body = pack(self.dir, 'build-a',
                             [[0, 16, 'one'], [30, 60, 'two']])
        index = PackedSymbolLookup({'build-a': (catalog, lookup_reader(body))})
        self.assertEqual(index.dependencies('build-a', 20), ())
        frames = index.resolve((Region(0x1000, 0x2000, 0, 'build-a'),),
                               [(0x1000 + 20, True)], max_bytes=192 << 10)
        self.assertEqual(frames, (Frame(0x1000 + 20, 'symbol gap', 'build-a'),))

    def test_bad_index_requirements(self):
        self.add('build-a', [[0, 16, 'alpha']])
        index = self.index()
        regions = (Region(0, 16, 0, 'build-a'),)
        for budget in (True, -1, 192 << 10 | 1, 1.5, 'x'):
            with self.assertRaises(ValueError):
                index.resolve(regions, [(5, True)], max_bytes=budget)
        with self.assertRaises(ValueError):
            index.resolve(regions, [], max_bytes=0)
        with self.assertRaises(ValueError):
            index.resolve(regions, [(5, True)] * 13, max_bytes=0)
        with self.assertRaises(ValueError):
            index.resolve(regions, [(5, 1)], max_bytes=0)
        with self.assertRaises(ValueError):
            index.resolve((Region(0, 16, 0, 'bad build!'),), [(5, True)], max_bytes=0)
        with self.assertRaises(ValueError):
            index.resolve((Region(8, 8, 0, 'build-a'),), [(5, True)], max_bytes=0)
        with self.assertRaises(ValueError):
            index.resolve((Region(0, 16, 0, 'build-a'), Region(8, 20, 0, 'build-a')),
                          [(5, True)], max_bytes=0)
        with self.assertRaises(ValueError):
            index.resolve((Region(0, 16, -1, 'build-a'),), [(5, True)], max_bytes=0)


class LargeArchiveTests(unittest.TestCase):
    SYMBOLS = 65_536

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.root.name)
        rows = [[i * 600, i * 600 + 400, ('sym_%05d_' % i) + 'x' * 240]
                for i in range(cls.SYMBOLS)]
        cls.catalog, cls.body = pack(cls.dir, 'big-1', rows)
        cls.name_bytes = sum(len(('sym_%05d_' % i) + 'x' * 240) for i in range(cls.SYMBOLS))

    @classmethod
    def tearDownClass(cls):
        cls.root.cleanup()

    def test_size_budget(self):
        self.assertLessEqual(len(self.catalog), 1 << 20)
        self.assertLessEqual(self.body.stat().st_size, self.name_bytes + (2 << 20))
        body = self.body.read_bytes()
        self.assertEqual(body.count(b'x'), 240 * self.SYMBOLS)

    def test_far_apart_queries(self):
        index = PackedSymbolLookup({'big-1': (self.catalog, lookup_reader(self.body))})
        region = Region(0, self.SYMBOLS * 600 + 1000, 0, 'big-1')
        pcs = [i * 600 + 100 for i in (0, 1, 500, 1000, 20_000, 40_000, 60_000, 65_535)]
        reader_calls = []

        def read(offset, count):
            reader_calls.append((offset, count))
            return self.body.read_bytes()[offset:offset + count]

        index = PackedSymbolLookup({'big-1': (self.catalog, read)})
        frames = index.resolve([region], [(pc, False) for pc in pcs], max_bytes=192 << 10)
        for pc, frame in zip(pcs, frames):
            self.assertEqual(frame.status, 'resolved')
            self.assertEqual(frame.symbol, 'sym_%05d_' % (pc // 600) + 'x' * 240)
            self.assertEqual(frame.displacement, 100)
        expected = {index.dependencies('big-1', pc)[0] for pc in pcs}
        self.assertEqual(set(reader_calls), expected)
        self.assertEqual(len(reader_calls), len(expected))
        for _, count in reader_calls:
            self.assertLessEqual(count, 16_384)

        zero = []
        zero_index = PackedSymbolLookup(
            {'big-1': (self.catalog, lambda o, c: zero.append((o, c)) or b'')})
        self.assertEqual([f.status for f in zero_index.resolve(
            [region], [(pc, True) for pc in pcs], max_bytes=0)], ['over budget'] * len(pcs))
        self.assertEqual(zero, [])


if __name__ == '__main__':
    unittest.main()
