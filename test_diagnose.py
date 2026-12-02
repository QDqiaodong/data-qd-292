"""Tests for diagnose_capture: clock-offset-aware capture attribution,
merge groups and pair witnesses.

The scenarios mirror the task acceptance criteria; the large 8,000-group
timing check lives in ``bench_diagnose.py``.
"""
import unittest

from symbols import diagnose_capture


def obs(time_start, time_end, pc_start, pc_end, build, image_start):
    return (time_start, time_end, pc_start, pc_end, build, image_start)


class AcceptanceOneTests(unittest.TestCase):
    """Same domain: frames 0/1 switch together (split edge record),
    frame 2 differs in one middle window; then move frame 1 to another
    domain and add a cross-domain exact merge."""

    def setUp(self):
        self.bounds = {'d1': (0, 1000)}
        a0, a1, a2 = 0x1000, 0x2000, 0x3000
        self.observations = [
            # Frame 0: build-a segment split into two edge-touching records.
            obs(0, 150, a0, a0 + 16, 'build-a', 0),
            obs(150, 300, a0, a0 + 16, 'build-a', 0),
            obs(300, 2000, a0, a0 + 16, 'build-b', 0),
            # Frame 1: same calibration switch at offset 300.
            obs(0, 300, a1, a1 + 16, 'build-a', 0),
            obs(300, 2000, a1, a1 + 16, 'build-b', 0),
            # Frame 2: matches at both ends, differs on offsets [200, 300).
            obs(0, 200, a2, a2 + 16, 'build-a', 0),
            obs(200, 400, a2, a2 + 16, 'build-b', 0),
            obs(400, 2000, a2, a2 + 16, 'build-b', 0),
        ]
        self.samples = [
            ('d1', 0, a0 + 5),
            ('d1', 0, a1 + 5),
            ('d1', 0, a2 + 5),
        ]
        self.pairs = [(0, 1), (0, 2), (1, 2), (0, 0), (2, 2)]

    def test_same_domain_merge_and_first_counterexample(self):
        result = diagnose_capture(self.bounds, self.observations,
                                 self.samples, pairs=self.pairs)
        frames = result['frames']
        expected_locations = (('build-a', 5), ('build-b', 5))
        for frame in frames:
            self.assertEqual(frame, ('ambiguous', expected_locations, False, False))
        self.assertEqual(result['groups'], ((0, 1), (2,)))
        self.assertEqual(result['pairs'], (
            ('same', None),
            ('different', (200, 200)),
            ('different', (200, 200)),
            ('same', None),   # self of a fully mapped varying frame
            ('same', None),
        ))

    def test_records_may_arrive_out_of_order(self):
        shuffled = list(reversed(self.observations))
        result = diagnose_capture(self.bounds, shuffled, self.samples,
                                  pairs=[(0, 2)])
        self.assertEqual(result['groups'], ((0, 1), (2,)))
        self.assertEqual(result['pairs'][0], ('different', (200, 200)))

    def test_cross_domain_split_and_lexicographic_witness(self):
        bounds = {'d1': (0, 1000), 'd2': (0, 1000)}
        samples = [
            ('d1', 0, 0x1005),
            ('d2', 0, 0x2005),   # frame 1 moved, identical attribution
            ('d1', 0, 0x3005),
            ('d1', 0, 0x4007),   # exact deterministic pair across domains
            ('d2', 0, 0x5007),
        ]
        observations = list(self.observations) + [
            obs(0, 2000, 0x4000, 0x4010, 'build-z', 0),
            obs(0, 2000, 0x5000, 0x5010, 'build-z', 0),
        ]
        pairs = [(0, 1), (1, 0), (3, 4), (0, 2), (4, 3)]
        result = diagnose_capture(bounds, observations, samples, pairs=pairs)

        # Frame 1's per-frame attribution is unchanged by the domain move.
        self.assertEqual(result['frames'][1],
                         ('ambiguous', (('build-a', 5), ('build-b', 5)), False, False))
        self.assertEqual(result['frames'][3],
                         ('exact', (('build-z', 7),), False, False))
        self.assertEqual(result['frames'][4],
                         ('exact', (('build-z', 7),), False, False))
        # The aligned pair can no longer be proved across independent domains;
        # the lexicographically earliest witness is (left low side a vs the
        # right high side b) = (0, 300).
        self.assertEqual(result['pairs'][0], ('different', (0, 300)))
        self.assertEqual(result['pairs'][1], ('different', (0, 300)))
        # Two deterministic equal locations merge across domains.
        self.assertEqual(result['pairs'][2], ('same', None))
        self.assertEqual(result['pairs'][4], ('same', None))
        self.assertEqual(result['pairs'][3], ('different', (200, 200)))
        self.assertEqual(result['groups'], ((0,), (1,), (2,), (3, 4)))

    def test_cross_domain_asymmetric_ranges_lex_order(self):
        # Left domain offsets [10, 20]: label A everywhere; right domain
        # [100, 102]: U on [100, 101), mapped B on [101, 103).
        bounds = {'dl': (10, 20), 'dr': (100, 102)}
        observations = [
            obs(10, 21, 0x1000, 0x1010, 'build-a', 0),   # left frame pc +5 -> a/5
            obs(100, 101, 0x2000, 0x2010, None, None),   # right: U at o=100
            obs(101, 103, 0x2000, 0x2010, 'build-b', 0), # right: b/5 at 101,102
        ]
        samples = [('dl', 0, 0x1005), ('dr', 0, 0x2005)]
        result = diagnose_capture(bounds, observations, samples, pairs=[(0, 1)])
        # Earliest lex tuple: smallest left offset 10 with right U at 100.
        self.assertEqual(result['pairs'][0], ('different', (10, 100)))
        # Reversed request orders the tuple by the requested left frame.
        result_rev = diagnose_capture(bounds, observations, samples, pairs=[(1, 0)])
        # Right-request-left is the U/B frame: its first run starts at 100
        # (U) and contradicts the other frame's mapped A at offset 10.
        self.assertEqual(result_rev['pairs'][0], ('different', (100, 10)))


class AcceptanceTwoTests(unittest.TestCase):
    def test_unknown_then_unmapped_then_mapped_witness_skips_unknown(self):
        bounds = {'d1': (0, 100)}
        pa, pb = 0x1000, 0x2000
        observations = [
            obs(30, 60, pa, pa + 16, None, None),          # A confirmed unmapped
            obs(60, 200, pa, pa + 16, 'build-c', 0),        # A maps to c/5
            obs(0, 200, pb, pb + 16, 'build-c', 0),        # B exact c/5
        ]
        samples = [('d1', 0, pa + 5), ('d1', 0, pb + 5)]
        result = diagnose_capture(bounds, observations, samples,
                                  pairs=[(0, 1), (1, 0), (0, 0), (1, 1)])
        self.assertEqual(result['frames'][0],
                         ('unknown', (('build-c', 5),), True, True))
        self.assertEqual(result['frames'][1],
                         ('exact', (('build-c', 5),), False, False))
        self.assertEqual(result['pairs'][0], ('different', (30, 30)))
        self.assertEqual(result['pairs'][1], ('different', (30, 30)))
        # Self of the evolving frame is not provable and has no witness.
        self.assertEqual(result['pairs'][2], ('insufficient', None))
        # Self of the exact frame is same.
        self.assertEqual(result['pairs'][3], ('same', None))
        self.assertEqual(result['groups'], ((0,), (1,)))

    def test_removing_proof_leaves_insufficient_and_separate_groups(self):
        bounds = {'d1': (0, 100)}
        pa, pb = 0x1000, 0x2000
        mapped_a = obs(60, 200, pa, pa + 16, 'build-c', 0)
        mapped_b = obs(0, 200, pb, pb + 16, 'build-c', 0)
        samples = [('d1', 0, pa + 5), ('d1', 0, pb + 5)]
        result = diagnose_capture(bounds, [mapped_a, mapped_b], samples,
                                  pairs=[(0, 1)])
        # A is unknown on [0,60) but its only mapped location equals B's.
        self.assertEqual(result['frames'][0],
                         ('unknown', (('build-c', 5),), True, False))
        self.assertEqual(result['pairs'][0], ('insufficient', None))
        self.assertEqual(result['groups'], ((0,), (1,)))

    def test_edge_touching_and_out_of_order_accepted(self):
        observations = [
            obs(100, 200, 0x1000, 0x1010, 'build-a', 0),
            obs(0, 100, 0x1000, 0x1010, 'build-a', 0),
            obs(200, 301, 0x1000, 0x1010, 'build-b', 0),
        ]
        result = diagnose_capture({'d': (0, 300)}, observations,
                                  [('d', 0, 0x1005)], pairs=[(0, 0)])
        self.assertEqual(result['frames'][0],
                         ('ambiguous', (('build-a', 5), ('build-b', 5)), False, False))
        self.assertEqual(result['pairs'][0], ('same', None))

    def test_overlap_hit_by_no_sample_still_invalid(self):
        observations = [
            obs(0, 1000, 0x1000, 0x2000, 'build-a', 0),
            # Last record overlaps the first in both dimensions; its
            # address range contains no sample pc.
            obs(500, 600, 0x1100, 0x1200, 'build-b', 0),
        ]
        with self.assertRaises(ValueError):
            diagnose_capture({'d': (0, 10)}, observations,
                             [('d', 0, 0x3000)])
        # A valid batch after the rejection works and keeps boundaries.
        result = diagnose_capture(
            {'d': (0, 10)},
            [obs(0, 100, 0x3000, 0x3010, 'build-a', 0)],
            [('d', 0, 0x3005)])
        self.assertEqual(result['frames'][0],
                         ('exact', (('build-a', 5),), False, False))

    def test_touching_boundaries_are_legal_in_both_dimensions(self):
        # Two records touch in time at 100 and in address at 0x1008;
        # neither axis overlaps (half-open), so the batch is valid even
        # though each record only covers part of the shared offset range.
        observations = [
            obs(0, 100, 0x1000, 0x1008, 'build-a', 0),
            obs(100, 200, 0x1008, 0x1010, 'build-b', 8),
        ]
        samples = [('d', 0, 0x1005), ('d', 0, 0x1009)]
        result = diagnose_capture({'d': (0, 200)}, observations, samples)
        self.assertEqual(result['frames'][0],
                         ('unknown', (('build-a', 5),), True, False))
        self.assertEqual(result['frames'][1],
                         ('unknown', (('build-b', 9),), True, False))

    def test_address_touch_with_shared_time_covers_exact_frames(self):
        # Same time interval overlaps fully; address intervals touch only,
        # so each frame is exactly attributed by its own record.
        observations = [
            obs(0, 201, 0x1000, 0x1008, 'build-a', 0),
            obs(0, 201, 0x1008, 0x1010, 'build-b', 8),
        ]
        samples = [('d', 0, 0x1005), ('d', 0, 0x1009)]
        result = diagnose_capture({'d': (0, 200)}, observations, samples)
        self.assertEqual(result['frames'][0],
                         ('exact', (('build-a', 5),), False, False))
        self.assertEqual(result['frames'][1],
                         ('exact', (('build-b', 9),), False, False))
        self.assertEqual(result['groups'], ((0,), (1,)))


class EmptyAndUnmappedTests(unittest.TestCase):
    def test_no_observations_is_all_unknown(self):
        result = diagnose_capture({'d': (0, 3)}, [],
                                 [('d', 10, 0x1000), ('d', 10, 0x2000)],
                                 pairs=[(0, 1), (0, 0)])
        self.assertEqual(result['frames'], (
            ('unknown', (), True, False),
            ('unknown', (), True, False)))
        self.assertEqual(result['groups'], ((0,), (1,)))
        self.assertEqual(result['pairs'], (
            ('insufficient', None), ('insufficient', None)))

    def test_all_confirmed_unmapped_is_not_a_difference(self):
        observations = [obs(0, 100, 0x1000, 0x1010, None, None),
                        obs(0, 100, 0x2000, 0x2010, None, None)]
        samples = [('d', 0, 0x1005), ('d', 0, 0x2005)]
        result = diagnose_capture({'d': (0, 50)}, observations, samples,
                                  pairs=[(0, 1), (0, 0)])
        self.assertEqual(result['frames'], (
            ('unmapped', (), False, True),
            ('unmapped', (), False, True)))
        self.assertEqual(result['groups'], ((0,), (1,)))
        # U-U neither proves same mapping nor a difference.
        self.assertEqual(result['pairs'], (
            ('insufficient', None), ('insufficient', None)))

    def test_mapped_vs_unmapped_is_different(self):
        observations = [
            obs(0, 100, 0x1000, 0x1010, 'build-a', 0),
            obs(0, 100, 0x2000, 0x2010, None, None),
        ]
        samples = [('d', 0, 0x1005), ('d', 0, 0x2005)]
        result = diagnose_capture({'d': (0, 10)}, observations, samples,
                                  pairs=[(0, 1)])
        self.assertEqual(result['pairs'][0], ('different', (0, 0)))
        self.assertEqual(result['groups'], ((0,), (1,)))


class ValidationTests(unittest.TestCase):
    def valid_kwargs(self, **overrides):
        kwargs = dict(clock_bounds={'d': (0, 10)},
                      observations=[obs(0, 100, 0x1000, 0x1010, 'b', 0)],
                      samples=[('d', 0, 0x1005)], pairs=())
        kwargs.update(overrides)
        return kwargs

    def assertValueError(self, **overrides):
        with self.assertRaises(ValueError):
            diagnose_capture(**self.valid_kwargs(**overrides))

    def test_clock_bounds_shape_and_identity(self):
        self.assertValueError(clock_bounds={})
        self.assertValueError(clock_bounds={('d%d' % i): (0, 1) for i in range(65)})
        self.assertValueError(clock_bounds={'bad build!': (0, 1)})
        self.assertValueError(clock_bounds={'d': (0,)})
        self.assertValueError(clock_bounds={'d': (1, 0)})
        self.assertValueError(clock_bounds={'d': (True, 1)})
        self.assertValueError(clock_bounds={'d': (-2**63 - 1, 1)})
        self.assertValueError(clock_bounds={'d': (0, 2**63)})
        self.assertValueError(clock_bounds=['not', 'a', 'dict'])

    def test_observation_limits_and_fields(self):
        self.assertValueError(
            observations=[obs(0, 1, i, i + 1, 'b', 0) for i in range(65537)])
        self.assertValueError(observations=[(0, 1, 0, 1, 'b')])
        self.assertValueError(observations=((0, 1, 0, 1, 'b', 0) for _ in range(1)))
        self.assertValueError(observations=[obs(True, 10, 0, 10, 'b', 0)])
        self.assertValueError(observations=[obs(0, True, 0, 10, 'b', 0)])
        self.assertValueError(observations=[obs(5, 5, 0, 10, 'b', 0)])
        self.assertValueError(observations=[obs(5, 4, 0, 10, 'b', 0)])
        self.assertValueError(observations=[obs(0, 2**63 + 1, 0, 10, 'b', 0)])
        self.assertValueError(observations=[obs(0, 10, -1, 10, 'b', 0)])
        self.assertValueError(observations=[obs(0, 10, 0, 2**64 + 1, 'b', 0)])
        self.assertValueError(observations=[obs(0, 10, 5, 5, 'b', 0)])
        self.assertValueError(observations=[obs(0, 10, 0, 10, 'bad!', 0)])
        self.assertValueError(observations=[obs(0, 10, 0, 10, 7, 0)])
        self.assertValueError(observations=[obs(0, 10, 0, 10, None, 5)])
        self.assertValueError(observations=[obs(0, 10, 0, 10, 'b', None)])
        self.assertValueError(observations=[obs(0, 10, 0, 10, 'b', True)])
        # Last record failing must still raise.
        with self.assertRaises(ValueError):
            diagnose_capture(
                {'d': (0, 10)},
                [obs(0, 10, 0, 10, 'b', 0), obs(0, 10, 0, 10, 'b', -1)],
                [('d', 0, 0)])

    def test_observation_boundary_values_accepted(self):
        # time end 2**63 and address end 2**64 with image_start 0 are legal.
        result = diagnose_capture(
            {'d': (0, 0)},
            [obs(0, 2**63, 0, 2**64, 'build-a', 0)],
            [('d', 0, 2**64 - 1)])
        self.assertEqual(result['frames'][0][0], 'exact')
        self.assertEqual(result['frames'][0][1], (('build-a', 2**64 - 1),))
        # The last reached image offset may be u64 max; one more is rejected.
        self.assertValueError(observations=[obs(0, 10, 0, 2**64, 'b', 1)])

    def test_sample_limits_and_calibration_overflow(self):
        self.assertValueError(samples=[])
        self.assertValueError(samples=[('d', 0, i) for i in range(32769)])
        self.assertValueError(samples=[('missing', 0, 1)])
        self.assertValueError(samples=[(1, 0, 1)])
        self.assertValueError(samples=[('d', True, 1)])
        self.assertValueError(samples=[('d', 0, True)])
        self.assertValueError(samples=[('d', 0, 2**64)])
        self.assertValueError(samples=[('d', 2**63, 1)])
        self.assertValueError(clock_bounds={'d': (0, 1)},
                              samples=[('d', 2**63 - 1, 1)])

    def test_pair_limits_and_positions(self):
        self.assertValueError(pairs=[(0, 0)] * 65)
        self.assertValueError(pairs=[(-1, 0)])
        self.assertValueError(pairs=[(1, 0)])
        self.assertValueError(pairs=[(True, 0)])
        self.assertValueError(pairs=[(0,)])
        # Duplicate / reversed / self requests are all fine.
        result = diagnose_capture(
            {'d': (0, 10)}, [obs(0, 100, 0x1000, 0x1010, 'b', 0)],
            [('d', 0, 0x1005)], pairs=[(0, 0), (0, 0)])
        self.assertEqual(len(result['pairs']), 2)


class IntersectionBudgetTests(unittest.TestCase):
    def test_boundary_131072_accepted_131073_rejected(self):
        n_obs = 65_536
        big_obs = [obs(2 * i, 2 * i + 1, 0, 100, 'build-x', 0)
                   for i in range(n_obs)]
        # Two frames over [0, 131072] each intersect every observation:
        # exactly 2 * 65536 = 131072 intersections.
        result = diagnose_capture(
            {'d1': (0, 131072)}, big_obs,
            [('d1', 0, 50), ('d1', 0, 50)])
        self.assertEqual(len(result['frames']), 2)
        # A third frame in a tight domain hits exactly one observation.
        with self.assertRaises(ValueError):
            diagnose_capture(
                {'d1': (0, 131072), 'd2': (0, 0)}, big_obs,
                [('d1', 0, 50), ('d1', 0, 50), ('d2', 0, 50)])

    def test_overlapping_observations_even_if_within_budget(self):
        # Two records overlap in both dimensions but the batch is tiny.
        with self.assertRaises(ValueError):
            diagnose_capture(
                {'d': (0, 10)},
                [obs(0, 100, 0, 100, 'a', 0), obs(50, 60, 50, 60, 'b', 0)],
                [('d', 0, 10)])


class MediumScaleStructureTests(unittest.TestCase):
    def test_60_groups_structure(self):
        groups_count = 60
        end_time = 10**9 + 1
        bounds = {'clk': (0, 10**9)}
        observations = []
        samples = []
        for g in range(groups_count):
            s = 10_000_000 + g * 1_000_000
            early = s - 500_000
            io = 1000 + g * 7
            base = 0x100000 + g * 0x10000
            # Frame 0 (position 3g): switch at s; its a-segment is split
            # into two edge-touching records.
            observations += [
                obs(0, s // 2, base, base + 0x100, 'build-a', io),
                obs(s // 2, s, base, base + 0x100, 'build-a', io),
                obs(s, end_time, base, base + 0x100, 'build-b', io),
                # Frame 1 (3g+1): same switch point s.
                obs(0, s, base + 0x1000, base + 0x1100, 'build-a', io),
                obs(s, end_time, base + 0x1000, base + 0x1100, 'build-b', io),
                # Frame 2 (3g+2): switches early at `early`, so it differs
                # from 0/1 on [early, s); first counterexample is `early`.
                obs(0, early, base + 0x2000, base + 0x2100, 'build-a', io),
                obs(early, end_time, base + 0x2000, base + 0x2100, 'build-b', io),
            ]
            samples += [('clk', 0, base + 5),
                        ('clk', 0, base + 0x1000 + 5),
                        ('clk', 0, base + 0x2000 + 5)]
        result = diagnose_capture(
            bounds, observations, samples,
            pairs=[(0, 1), (0, 2),
                   (3 * (groups_count - 1), 3 * (groups_count - 1) + 1),
                   (3 * (groups_count - 1), 3 * (groups_count - 1) + 2)])
        self.assertEqual(len(result['frames']), 3 * groups_count)
        self.assertEqual(len(result['groups']), 2 * groups_count)
        for g in range(groups_count):
            io = 1000 + g * 7
            expected = (('build-a', io + 5), ('build-b', io + 5))
            for k in range(3):
                self.assertEqual(result['frames'][3 * g + k][1], expected)
                self.assertEqual(result['frames'][3 * g + k][0], 'ambiguous')
            self.assertEqual(result['groups'][2 * g], (3 * g, 3 * g + 1))
            self.assertEqual(result['groups'][2 * g + 1], (3 * g + 2,))
        self.assertEqual(result['pairs'][0], ('same', None))
        self.assertEqual(result['pairs'][1], ('different', (9_500_000, 9_500_000)))
        last_s = 10_000_000 + (groups_count - 1) * 1_000_000
        last_early = last_s - 500_000
        self.assertEqual(result['pairs'][2], ('same', None))
        self.assertEqual(result['pairs'][3],
                         ('different', (last_early, last_early)))


if __name__ == '__main__':
    unittest.main()
