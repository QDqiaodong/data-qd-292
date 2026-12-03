"""Tests for RewriteCapture: linker-provenance attribution and sampling
filters.

Scenarios mirror the three acceptance criteria:

1. folded/cloned blocks with a shared copy, duplicate parent paths and an
   exclusive copy; two subscriptions over the same map, neighbour half-open
   boundaries, unmapped/unknown PCs and unchanged legacy lookups;
2. a copy with an explicit source plus a missing (``None``) parent beside
   an unloaded origin, its repair, a tight slot limit and batch rejection;
3. an 8,192-origin / 8,192-copy scale fixture with multi-level folding,
   timing and peak RSS.
"""
import json
import resource
import tempfile
import unittest
from pathlib import Path

from symbols import (
    Frame,
    PackedSymbolLookup,
    Region,
    RewriteCapture,
    SymbolLookup,
    pack_export,
)


def peak_rss_bytes():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024


# --------------------------------------------------------------------------
# Criterion 1 fixture
#
# origins 0 (build-a) and 1 (build-b) share one original range.  Block 2
# folds both; blocks 3 and 4 each fold block 2 again, so the two rewrite
# paths back to block 0 deduplicate.  Block 5 is an exclusive build-a copy.
# --------------------------------------------------------------------------

def fixture_one():
    origins = [('build-a', 0x100, 4), ('build-b', 0x200, 4)]
    rewrites = [
        (4, (0, 1)),      # 2: shared fold of build-a and build-b
        (4, (2,)),        # 3: first path back to the fold
        (4, (3, 0)),      # 4: second path back through 3 and 0 (dedup)
        (4, (0,)),        # 5: exclusive build-a copy
    ]
    installed = [
        (0x400000, 4),    # shared copy (block 4)
        (0x401000, 5),    # exclusive build-a copy
        (0x401004, 5),    # adjacent half-open neighbour
    ]
    regions = [Region(0x400000, 0x402000, 0, 'build-map')]
    return regions, origins, rewrites, installed


class CriterionOneTests(unittest.TestCase):
    def setUp(self):
        self.capture = RewriteCapture(*fixture_one())

    def test_shared_pc_attribution_deduplicates_parent_paths(self):
        self.assertEqual(
            self.capture.attribute([0x400000, 0x400002]),
            (('ambiguous', (('build-a', 0x100), ('build-b', 0x200))),
             ('ambiguous', (('build-a', 0x102), ('build-b', 0x202)))))
        # The exclusive copy is a single source, offset within the block.
        self.assertEqual(
            self.capture.attribute([0x401001, 0x401005]),
            (('exact', (('build-a', 0x101),)),
             ('exact', (('build-a', 0x101),))))

    def test_half_open_installed_boundaries(self):
        # 0x401004 starts the second copy; 0x401008 is just past both.
        self.assertEqual(
            self.capture.attribute([0x401004, 0x401008]),
            (('exact', (('build-a', 0x100),)), ('unknown', ())))

    def test_unmapped_and_in_region_unknown(self):
        self.assertEqual(
            self.capture.attribute([0x3FFFFF, 0x400FF0, 0x402000]),
            (('unmapped', ()), ('unknown', ()), ('unmapped', ())))

    def test_exclusive_only_subscription(self):
        expected = (
            ('exclusive', 'ready', ((0x401000, 0x401008),), 1,
             ((0, 4, 0, 0),)),)
        self.assertEqual(
            self.capture.plan([('exclusive', 8, [(0, 0, 4)])]), expected)

    def test_shared_subscription_splits_at_the_half_block(self):
        expected = (
            ('both', 'ready', ((0x400000, 0x400002), (0x401000, 0x401008)),
             2, ((2, 2, 0, 0), (2, 0, 0, 0))),)
        self.assertEqual(
            self.capture.plan([('both', 4, [(0, 0, 4), (1, 0, 2)])]),
            expected)


    def test_two_subscriptions_over_one_map(self):
        self.assertEqual(
            self.capture.plan([
                ('exclusive', 8, [(0, 0, 4)]),
                ('both', 4, [(0, 0, 4), (1, 0, 2)])]),
            (('exclusive', 'ready', ((0x401000, 0x401008),), 1,
              ((0, 4, 0, 0),)),
             ('both', 'ready', ((0x400000, 0x400002), (0x401000, 0x401008)),
              2, ((2, 2, 0, 0), (2, 0, 0, 0)))))
        self.assertEqual(
            self.capture.attribute([0x400001]),
            (('ambiguous', (('build-a', 0x101), ('build-b', 0x201))),))

    def test_legacy_symbol_lookup_still_lands_on_runtime_build(self):
        # The mapped region resolves the PC to build-map regardless of the
        # logical sources RewriteCapture reports for the same address.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            export = root / 'map.json'
            export.write_text(json.dumps(
                {'build': 'build-map', 'symbols': [[0, 0x2000, 'map_sym']]}),
                encoding='utf-8')
            legacy = SymbolLookup({'build-map': export})
            regions = fixture_one()[0]
            self.assertEqual(
                legacy.resolve(regions, [0x400000]),
                (Frame(0x400000, 'resolved', 'build-map', 'map_sym', 0),))
            body = root / 'map.body'
            catalog = pack_export('build-map', export, body)
            payload = body.read_bytes()
            packed = PackedSymbolLookup(
                {'build-map': (catalog, lambda o, c: payload[o:o + c])})
            self.assertEqual(
                packed.resolve(regions, [(0x400000, True)], max_bytes=4096),
                (Frame(0x400000, 'resolved', 'build-map', 'map_sym', 0),))

# --------------------------------------------------------------------------
# Criterion 2 fixture
#
# origin 0 (build-a) has one loaded copy (block 3) whose rewrite may have a
# missing parent; origin 1 (build-z) is never loaded; origin 2 (build-a) is
# an adjacent loaded origin so a repaired copy merges with it.
# --------------------------------------------------------------------------

def fixture_two(missing_parent):
    origins = [('build-a', 0x100, 4), ('build-z', 0x300, 4),
               ('build-a', 0x108, 4)]
    rewrites = [(4, (0, None) if missing_parent else (0,))]
    installed = [(0x500000, 3), (0x500004, 2)]
    regions = [Region(0x500000, 0x501000, 0, 'build-map')]
    return regions, origins, rewrites, installed


class CriterionTwoTests(unittest.TestCase):
    SUB = [('sub', 4, [(0, 0, 4), (1, 0, 4), (2, 0, 4)])]

    def expected(self, ranges, coverage):
        return (('sub', 'ready', tuple(ranges), len(ranges), tuple(coverage)),)

    def test_missing_parent_blocks_and_keeps_known_location(self):
        capture = RewriteCapture(*fixture_two(missing_parent=True))
        self.assertEqual(
            capture.attribute([0x500000]),
            (('unknown', (('build-a', 0x100),)),))
        self.assertEqual(
            capture.plan(self.SUB),
            self.expected([(0x500004, 0x500008)],
                          [(0, 0, 4, 0), (0, 0, 0, 4), (4, 0, 0, 0)]))

    def test_repair_restores_coverage_and_merges_adjacent_ranges(self):
        capture = RewriteCapture(*fixture_two(missing_parent=False))
        self.assertEqual(
            capture.attribute([0x500000]),
            (('exact', (('build-a', 0x100),)),))
        self.assertEqual(
            capture.plan(self.SUB),
            self.expected([(0x500000, 0x500008)],
                          [(4, 0, 0, 0), (0, 0, 0, 4), (4, 0, 0, 0)]))

    def test_slot_limit_relowers_slots_by_one(self):
        capture = RewriteCapture(*fixture_one())
        expected = (
            ('both', 'slot-limit', (), 2,
             ((2, 2, 0, 0), (2, 0, 0, 0))),)
        self.assertEqual(
            capture.plan([('both', 1, [(0, 0, 4), (1, 0, 2)])]), expected)

    def test_batch_is_all_or_nothing_and_reusable(self):
        capture = RewriteCapture(*fixture_one())
        with self.assertRaises(ValueError):
            capture.plan([('exclusive', 8, [(0, 0, 4)]),
                          ('bad', 8, [(9, 0, 1)])])
        expected = (
            ('exclusive', 'ready', ((0x401000, 0x401008),), 1,
             ((0, 4, 0, 0),)),)
        self.assertEqual(
            capture.plan([('exclusive', 8, [(0, 0, 4)])]), expected)



class ValidationTests(unittest.TestCase):
    def test_unloaded_blocks_are_still_validated(self):
        # A rewrite that is never installed still may not reference an
        # out-of-range id or a differently wide parent.
        regions, origins, _rewrites, installed = fixture_one()
        with self.assertRaises(ValueError):
            RewriteCapture(regions, origins,
                           [(4, (0, 1)), (4, (2,)), (4, (3, 0)), (4, (0,)),
                            (4, (99,))], installed)
        with self.assertRaises(ValueError):
            RewriteCapture(regions, origins, [(4, (0, 1)), (2, (2,))],
                           installed)
        # Wrong parent width on an unloaded rewrite.
        with self.assertRaises(ValueError):
            RewriteCapture(regions, origins, [(4, (0, 1)), (5, (2,))],
                           installed)

    def test_input_limits_and_shapes(self):
        # 8,193 origins exceed the 8,192-origin limit.
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', i * 8, 8) for i in range(8193)],
                           [], [])
        # 32,513 rewrites on top of 256 origins exceed the 32,768 block
        # limit; block count is rejected before the parent-entry budget.
        origins = [('build-a', i * 512, 8) for i in range(256)]
        rewrites = [(8, (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
                       15)) for _ in range(32_513)]
        with self.assertRaises(ValueError):
            RewriteCapture([], origins, rewrites, [])
        # Overlapping origins within one build.
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', 0, 8), ('build-a', 4, 8)], [], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', 0, 8), ('build-a', 0, 8)], [], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', 0, True)], [], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build!', 0, 8)], [], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', 0, 0)], [], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', 0, 65)], [], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', 2 ** 64 - 4, 8)], [], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [], [(1, (0,))], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [], [(8, ())], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [], [(8, (None, None))], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [], [(8, (0, 0))], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [], [(8, (True,))], [])
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', 0, 8)], [(8, tuple([0] * 16 + [None]))], [])
        # 8,193 rewrites of 16 parents = 131,088 parent entries.
        with self.assertRaises(ValueError):
            RewriteCapture([], [('build-a', i * 8, 8) for i in range(17)],
                           [(8, tuple(range(16)))] * 8193, [])
        # Installed references must be inside a region and not overlap.
        regions = [Region(0, 16, 0, 'b')]
        with self.assertRaises(ValueError):
            RewriteCapture(regions, [], [], [(0, 0)])
        with self.assertRaises(ValueError):
            RewriteCapture(regions, [], [], [(8, 0)])
        with self.assertRaises(ValueError):
            RewriteCapture(regions, [], [], [(True, 0)])
        with self.assertRaises(ValueError):
            RewriteCapture(regions, [('build-a', 0, 8)], [], [(0, 0), (4, 0)])
        with self.assertRaises(ValueError):
            RewriteCapture([Region(0, 16, 0, 'b'), Region(8, 24, 0, 'b')],
                           [('build-a', 0, 8)], [], [(0, 0)])
        # A loaded block may end exactly at 2**64.
        RewriteCapture([Region(2 ** 64 - 8, 2 ** 64, 0, 'b')],
                       [('build-a', 0, 8)], [], [(2 ** 64 - 8, 0)])

    def test_attribute_batch_validation(self):
        capture = RewriteCapture(*fixture_one())
        with self.assertRaises(ValueError):
            capture.attribute([0x400000] * 65)
        with self.assertRaises(ValueError):
            capture.attribute([-1])
        with self.assertRaises(ValueError):
            capture.attribute([True])
        self.assertEqual(capture.attribute([0x400000])[0][0], 'ambiguous')

    def test_plan_batch_validation(self):
        capture = RewriteCapture(*fixture_one())
        with self.assertRaises(ValueError):
            capture.plan([('r', 8, [(0, 0, 4)])] * 9)
        with self.assertRaises(ValueError):
            capture.plan([('r', -1, [])])
        with self.assertRaises(ValueError):
            capture.plan([('r', 8193, [])])
        with self.assertRaises(ValueError):
            capture.plan([('r', 8, [(0, 3, 2)])])
        with self.assertRaises(ValueError):
            capture.plan([('r', 8, [(0, 0, 4), (0, 2, 4)])])
        # Eight distinct subscriptions, then a duplicate reader.
        batch = [('r%d' % k, 8, [(0, 0, 4)]) for k in range(8)]
        with self.assertRaises(ValueError):
            capture.plan(batch + [('r0', 8, [])])
        with self.assertRaises(ValueError):
            capture.plan([('bad reader!', 8, [])])
        # Touching wants for one origin are legal.
        expected = (
            ('r', 'ready', ((0x401000, 0x401008),), 1,
             ((0, 2, 0, 0), (0, 2, 0, 0))),)
        self.assertEqual(
            capture.plan([('r', 8, [(0, 0, 2), (0, 2, 4)])]), expected)


# --------------------------------------------------------------------------
# Criterion 3: folded scale fixture
# --------------------------------------------------------------------------

def fixture_scale():
    origins = [('src', i * 8, 8) for i in range(8192)]
    rewrites = []
    base = 8192
    previous = list(range(2048))
    while len(previous) > 1:
        following = []
        for start in range(0, len(previous), 16):
            chunk = tuple(previous[start:start + 16])
            if len(chunk) == 1:
                following.append(chunk[0])
                continue
            rewrites.append((8, chunk))
            following.append(base + len(rewrites) - 1)
        previous = following
    shared = previous[0]
    run_ids = []
    for index in range(4096):
        first = 2048 + index % 2048
        second = 2048 + (index + 1) % 2048
        if second == first:
            second = 2048 + (index + 2) % 2048
        rewrites.append((8, (shared, first, second)))
        run_ids.append(base + len(rewrites) - 1)
    for index in range(4096):
        rewrites.append((8, (shared, 4096 + index)))
        run_ids.append(base + len(rewrites) - 1)
    base_pc = 0x800000
    installed = [(base_pc + 8 * i, run_ids[i]) for i in range(8192)]
    regions = [Region(base_pc, base_pc + 8 * 8192, 0, 'map')]
    return regions, origins, rewrites, installed


class CriterionThreeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.args = fixture_scale()
        cls.capture = RewriteCapture(*cls.args)

    def test_first_half_only(self):
        result = self.capture.plan(
            [('first', 8192, [(i, 0, 8) for i in range(4096)])])
        self.assertEqual(result[0][1], 'ready')
        self.assertEqual(result[0][2], ((0x800000, 0x800000 + 4096 * 8),))
        self.assertEqual(result[0][3], 1)
        # Shared origins (0..2047) each have 8 partial bytes across the
        # shared block; the pair origins (2048..4095) appear only in one
        # block, so all their loaded copies are collectable.
        coverage = result[0][4]
        self.assertEqual(len(coverage), 4096)
        self.assertEqual(coverage[:2], ((0, 8, 0, 0), (0, 8, 0, 0)))
        self.assertEqual(coverage[2047], (0, 8, 0, 0))
        self.assertEqual(coverage[2048], (8, 0, 0, 0))
        self.assertEqual(set(coverage), {(0, 8, 0, 0), (8, 0, 0, 0)})

    def test_add_remaining_first_four_bytes(self):
        result = self.capture.plan(
            [('all', 8192,
              [(i, 0, 8) for i in range(4096)] +
              [(i, 0, 4) for i in range(4096, 8192)])])
        ranges = result[0][2]
        self.assertEqual(result[0][1], 'ready')
        self.assertEqual(result[0][3], 4096)
        # The whole first half stays contiguous, and the first four bytes of
        # the next shared block merge onto its end.  Every later block
        # contributes only its first four bytes, so ranges restart at +4.
        self.assertEqual(
            ranges[:2],
            ((0x800000, 0x800000 + 4096 * 8 + 4),
             (0x800000 + 4096 * 8 + 8, 0x800000 + 4096 * 8 + 12)))
        self.assertEqual(ranges[-1],
                         (0x800000 + 8 * 8191, 0x800000 + 8 * 8191 + 4))
        coverage = result[0][4]
        # Pair origins gain their first four bytes; shared origins split.
        self.assertEqual(coverage[0], (4, 4, 0, 0))
        self.assertEqual(coverage[2048], (8, 0, 0, 0))
        self.assertEqual(coverage[4096], (4, 0, 0, 0))

    def test_peak_rss_and_time(self):
        import time
        args = fixture_scale()  # fixture prepared before timing
        before = peak_rss_bytes()
        start = time.time()
        capture = RewriteCapture(*args)
        capture.plan([('first', 8192, [(i, 0, 8) for i in range(4096)])])
        capture.plan([('all', 8192,
                       [(i, 0, 8) for i in range(4096)] +
                       [(i, 0, 4) for i in range(4096, 8192)])])
        elapsed = time.time() - start
        after = peak_rss_bytes()
        self.assertLessEqual(after - before, 64 << 20)
        self.assertLessEqual(elapsed, 8.0)


if __name__ == '__main__':
    unittest.main()
