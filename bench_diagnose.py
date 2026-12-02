"""Acceptance-3 scale check for ``diagnose_capture``.

Builds the synthetic fixtures *before* timing and runs two 8,000-group
batches (24,000 frames each):

1. shared clock domain, >= 10**12 integer offsets, staggered change times,
   per-group distinct image offsets, 64,000 observations;
2. per-sample varying possible time windows plus 1,536 cover-all-address
   observations that miss every frame in time, reaching the 65,536 record
   cap.

Both calls must finish in under 8 seconds in a normal Linux container and
the exact candidate/group/pair checks are asserted.

Run: ``python3 -B bench_diagnose.py``
"""
import time

from symbols import diagnose_capture

GROUPS = 8_000
DOMAIN_HI = 10**12
STEP = 125_000_000
SWITCH_BASE = 100_000_000
MIDDLE = 1_000_000
END_OFF = DOMAIN_HI + 1
ADDR_BASE = 0x100000
GROUP_STRIDE = 0x10000
FRAME_STRIDE = 0x1000
ADDR_LEN = 0x100
IMG_BASE = 1_000
IMG_STEP = 7
TIME_LIMIT_SECONDS = 8.0


def switch_of(group):
    return SWITCH_BASE + group * STEP


def group_address(group, frame):
    start = ADDR_BASE + group * GROUP_STRIDE + frame * FRAME_STRIDE
    return start, start + ADDR_LEN, start + 5


def build_variant_one():
    bounds = {'clk': (0, DOMAIN_HI)}
    observations = []
    samples = []
    for g in range(GROUPS):
        switch = switch_of(g)
        image_base = IMG_BASE + g * IMG_STEP
        early = switch - MIDDLE
        late = switch + MIDDLE

        p0s, p0e, p0pc = group_address(g, 0)
        mid = switch // 2
        observations.extend((
            (0, mid, p0s, p0e, 'build-a', image_base),
            (mid, switch, p0s, p0e, 'build-a', image_base),
            (switch, END_OFF, p0s, p0e, 'build-b', image_base),
        ))

        p1s, p1e, p1pc = group_address(g, 1)
        observations.extend((
            (0, switch, p1s, p1e, 'build-a', image_base),
            (switch, END_OFF, p1s, p1e, 'build-b', image_base),
        ))

        p2s, p2e, p2pc = group_address(g, 2)
        observations.extend((
            (0, early, p2s, p2e, 'build-a', image_base),
            (early, late, p2s, p2e, 'build-b', image_base),
            (late, END_OFF, p2s, p2e, 'build-b', image_base),
        ))

        samples.extend((
            ('clk', 0, p0pc),
            ('clk', 0, p1pc),
            ('clk', 0, p2pc),
        ))

    last = GROUPS - 1
    pairs = [
        (0, 1), (0, 2),
        (3 * last, 3 * last + 1),
        (3 * last, 3 * last + 2),
        (3 * last + 1, 3 * last + 2),
    ]
    return bounds, observations, samples, pairs


def build_variant_two():
    """Every sample gets a distinct tick/window; per-frame observation times
    are shifted so offset-space label functions still align inside a group.
    Global cover-address observations sit far outside every time window."""
    bounds = {'clk': (0, DOMAIN_HI)}
    observations = []
    samples = []
    for g in range(GROUPS):
        switch = switch_of(g)
        image_base = IMG_BASE + g * IMG_STEP
        early = switch - MIDDLE
        late = switch + MIDDLE

        for frame in range(3):
            tick = 3 * g + frame
            ps, pe, pc = group_address(g, frame)
            if frame == 0:
                mid = tick + switch // 2
                rows = (
                    (tick, mid, ps, pe, 'build-a', image_base),
                    (mid, tick + switch, ps, pe, 'build-a', image_base),
                    (tick + switch, tick + END_OFF, ps, pe, 'build-b', image_base),
                )
            elif frame == 1:
                rows = (
                    (tick, tick + switch, ps, pe, 'build-a', image_base),
                    (tick + switch, tick + END_OFF, ps, pe, 'build-b', image_base),
                )
            else:
                rows = (
                    (tick, tick + early, ps, pe, 'build-a', image_base),
                    (tick + early, tick + late, ps, pe, 'build-b', image_base),
                    (tick + late, tick + END_OFF, ps, pe, 'build-b', image_base),
                )
            observations.extend(rows)
            samples.append(('clk', tick, pc))

    global_start = 2 * 10**12
    needed = 65_536 - len(observations)
    if needed != 1_536:
        raise RuntimeError('unexpected base observation count: %d' % len(observations))
    for j in range(needed):
        observations.append((global_start + 2 * j, global_start + 2 * j + 1,
                              0, 1 << 40, 'build-global', 0))

    pairs = [(0, 1), (0, 2), (3 * (GROUPS - 1), 3 * (GROUPS - 1) + 2)]
    return bounds, observations, samples, pairs


def check_variant_one(result):
    frames, groups, pairs = result['frames'], result['groups'], result['pairs']
    assert len(frames) == 24_000
    assert len(groups) == 16_000
    for g in range(GROUPS):
        expected = (('build-a', IMG_BASE + g * IMG_STEP + 5),
                    ('build-b', IMG_BASE + g * IMG_STEP + 5))
        for k in range(3):
            assert frames[3 * g + k] == ('ambiguous', expected, False, False)
        assert groups[2 * g] == (3 * g, 3 * g + 1)
        assert groups[2 * g + 1] == (3 * g + 2,)
    assert [p for group in groups for p in group] == list(range(24_000))
    assert pairs[0] == ('same', None)
    first_witness = switch_of(0) - MIDDLE
    last_witness = switch_of(GROUPS - 1) - MIDDLE
    assert pairs[1] == ('different', (first_witness, first_witness))
    assert pairs[2] == ('same', None)
    assert pairs[3] == ('different', (last_witness, last_witness))
    assert pairs[4] == ('different', (last_witness, last_witness))


def check_variant_two(result):
    frames, groups, pairs = result['frames'], result['groups'], result['pairs']
    assert len(frames) == 24_000
    assert len(groups) == 16_000
    for g in range(GROUPS):
        expected = (('build-a', IMG_BASE + g * IMG_STEP + 5),
                    ('build-b', IMG_BASE + g * IMG_STEP + 5))
        for k in range(3):
            assert frames[3 * g + k][1] == expected
            assert frames[3 * g + k][0] == 'ambiguous'
        assert groups[2 * g] == (3 * g, 3 * g + 1)
        assert groups[2 * g + 1] == (3 * g + 2,)
    assert [p for group in groups for p in group] == list(range(24_000))
    assert pairs[0] == ('same', None)
    first_witness = switch_of(0) - MIDDLE
    last_witness = switch_of(GROUPS - 1) - MIDDLE
    assert pairs[1] == ('different', (first_witness, first_witness))
    assert pairs[2] == ('different', (last_witness, last_witness))


def run_variant(name, builder, checker):
    build_started = time.perf_counter()
    batch = builder()
    build_seconds = time.perf_counter() - build_started
    bounds, observations, samples, pairs = batch

    started = time.perf_counter()
    result = diagnose_capture(bounds, observations, samples, pairs=pairs)
    call_seconds = time.perf_counter() - started

    checker(result)
    print('%s: observations=%d samples=%d pairs=%d groups=%d frames=%d'
          % (name, len(observations), len(samples), len(pairs),
             len(result['groups']), len(result['frames'])))
    print('  fixture build %.3fs; diagnose_capture call %.3fs (limit %.0fs)'
          % (build_seconds, call_seconds, TIME_LIMIT_SECONDS))
    print('  first/last pair witnesses:', result['pairs'][:2], '...',
          result['pairs'][-2:])
    if call_seconds >= TIME_LIMIT_SECONDS:
        raise AssertionError('%s took %.3fs' % (name, call_seconds))
    return call_seconds


def main():
    first = run_variant('variant-1 shared window ', build_variant_one,
                        check_variant_one)
    second = run_variant('variant-2 varied windows', build_variant_two,
                         check_variant_two)
    print('SCALE CHECK OK: max call time %.3fs' % max(first, second))


if __name__ == '__main__':
    main()
