"""Runnable minimal example for ``symbols.diagnose_capture``.

Run with::

    python3 -B diagnose_demo.py

It builds one synthetic capture batch (no symbol files needed) and prints
the public return values for the same-domain merge, the cross-domain split
with its earliest counterexample, and the evidence-lost case.
"""
from symbols import diagnose_capture


def observation(t0, t1, pc0, pc1, build, image_start):
    return (t0, t1, pc0, pc1, build, image_start)


def main():
    # One clock domain whose offset may be any integer in [0, 1000].
    clock_bounds = {'clk': (0, 1000)}
    addr0, addr1, addr2 = 0x1000, 0x2000, 0x3000

    # Three frames at different addresses.  Every frame can reach exactly
    # two build locations: (build-a, 5) and (build-b, 5).  Frames 0 and 1
    # switch at the same offset 300; frame 2 switches early at 200 and is
    # therefore different on offsets [200, 300).  Frame 0's build-a segment
    # is recorded as two edge-touching pieces.
    observations = [
        observation(0, 150, addr0, addr0 + 16, 'build-a', 0),
        observation(150, 300, addr0, addr0 + 16, 'build-a', 0),
        observation(300, 2000, addr0, addr0 + 16, 'build-b', 0),
        observation(0, 300, addr1, addr1 + 16, 'build-a', 0),
        observation(300, 2000, addr1, addr1 + 16, 'build-b', 0),
        observation(0, 200, addr2, addr2 + 16, 'build-a', 0),
        observation(200, 400, addr2, addr2 + 16, 'build-b', 0),
        observation(400, 2000, addr2, addr2 + 16, 'build-b', 0),
    ]
    samples = [
        ('clk', 0, addr0 + 5),
        ('clk', 0, addr1 + 5),
        ('clk', 0, addr2 + 5),
    ]
    result = diagnose_capture(
        clock_bounds, observations, samples,
        pairs=[(0, 1), (0, 2), (1, 2)])

    print('same clock domain:')
    for position, frame in enumerate(result['frames']):
        print('  frame %d -> %s' % (position, frame))
    print('  groups:', result['groups'])
    print('  pairs :', result['pairs'])
    # frames 0 and 1 agree under every shared offset -> merged; the first
    # counterexample against frame 2 is the shared offset 200.
    assert result['groups'] == ((0, 1), (2,))
    assert result['pairs'] == (
        ('same', None),
        ('different', (200, 200)),
        ('different', (200, 200)),
    )

    # Move frame 1 to an independent clock domain with the same offset range
    # and the same per-frame evidence.  Offsets are now chosen independently,
    # so the aligned-but-varying functions can no longer be merged.
    cross_bounds = {'clk-a': (0, 1000), 'clk-b': (0, 1000)}
    cross_samples = [
        ('clk-a', 0, addr0 + 5),
        ('clk-b', 0, addr1 + 5),
        ('clk-a', 0, addr2 + 5),
    ]
    cross = diagnose_capture(cross_bounds, observations, cross_samples,
                             pairs=[(0, 1), (0, 2)])
    print('two independent clock domains:')
    print('  groups:', cross['groups'])
    print('  pairs :', cross['pairs'])
    assert cross['groups'] == ((0,), (1,), (2,))
    # Lexicographically earliest (left_offset, right_offset) counterexample:
    # left frame 0 is on its build-a side at offset 0 while right frame 1
    # is on its build-b side (offset 300).
    assert cross['pairs'][0] == ('different', (0, 300))

    # Lose the observation that proved the difference (frame 2's early
    # build-b segment).  No contradiction remains and the unknown gap means
    # the pair is insufficient; the frames stay in separate groups.
    surviving = [row for row in observations
                 if not (row[2] == addr2 and row[0] == 200 and row[1] == 400)]
    lost = diagnose_capture(clock_bounds, surviving, samples, pairs=[(0, 2)])
    print('after dropping the middle observation:')
    print('  frame 2 ->', lost['frames'][2])
    print('  groups  :', lost['groups'])
    print('  pairs   :', lost['pairs'])
    assert lost['pairs'][0] == ('insufficient', None)
    assert lost['groups'] == ((0, 1), (2,))
    print('diagnose_capture demo OK')


if __name__ == '__main__':
    main()
