"""Runnable acceptance walkthrough for RewriteCapture.

Prints the shared PC's actual sources, the two subscriptions' ranges and
coverage, the plan before and after repairing a missing parent, and the
scale fixture's filter counts, clock time and peak RSS delta.
"""
import resource
import time

from symbols import Region, RewriteCapture


def peak_rss_mib():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024 / (1 << 20)


def fixture_one():
    origins = [('build-a', 0x100, 4), ('build-b', 0x200, 4)]
    rewrites = [(4, (0, 1)), (4, (2,)), (4, (3, 0)), (4, (0,))]
    installed = [(0x400000, 4), (0x401000, 5), (0x401004, 5)]
    regions = [Region(0x400000, 0x402000, 0, 'build-map')]
    return regions, origins, rewrites, installed


def fixture_two(missing):
    origins = [('build-a', 0x100, 4), ('build-z', 0x300, 4),
               ('build-a', 0x108, 4)]
    rewrites = [(4, (0, None)) if missing else (4, (0,))]
    installed = [(0x500000, 3), (0x500004, 2)]
    regions = [Region(0x500000, 0x501000, 0, 'build-map')]
    return regions, origins, rewrites, installed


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


def main():
    capture = RewriteCapture(*fixture_one())
    print('shared PC sources:',
          capture.attribute([0x400000, 0x400001])[0])
    print('legacy build attribution still resolves per PC; '
          'RewriteCapture does not read symbol names.')
    for sub in ([('exclusive', 8, [(0, 0, 4)])],
                [('both', 4, [(0, 0, 4), (1, 0, 2)])]):
        print('subscription', sub[0][0], '->', capture.plan(sub)[0])

    print()
    for missing in (True, False):
        capture = RewriteCapture(*fixture_two(missing))
        label = 'missing parent' if missing else 'repaired'
        print(label, 'attribute', capture.attribute([0x500000])[0])
        print(label, 'plan', capture.plan(
            [('sub', 4, [(0, 0, 4), (1, 0, 4), (2, 0, 4)])])[0])

    print()
    args = fixture_scale()  # fixture prepared before timing
    start = time.time()
    before = peak_rss_mib()
    capture = RewriteCapture(*args)
    first = capture.plan([('first', 8192,
                           [(i, 0, 8) for i in range(4096)])])[0]
    second = capture.plan([('all', 8192,
                            [(i, 0, 8) for i in range(4096)] +
                            [(i, 0, 4) for i in range(4096, 8192)])])[0]
    after = peak_rss_mib()
    print('scale first-half needed_slots', first[3],
          'ranges', len(first[2]))
    print('scale extended needed_slots', second[3],
          'ranges', len(second[2]))
    print('scale elapsed %.3fs, peak RSS delta %.1f MiB'
          % (time.time() - start, after - before))


if __name__ == '__main__':
    main()
