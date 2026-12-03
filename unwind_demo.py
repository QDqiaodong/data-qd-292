"""Runnable acceptance walkthrough for ``symbols.unwind_capture``.

Run with::

    python3 -B unwind_demo.py

It prints, straight from the public entry point's results:

1. the two build positions one raw boundary PC takes in a signal -> call
   chain (acceptance 1);
2. both recapture decisions over the same missing pages, with the actual
   requested page sets (acceptance 2);
3. the 16,384-page scale run: pages consumed from the one-shot stream and
   the peak RSS delta of the call (acceptance 3).
"""
import resource
import struct

from symbols import Region, unwind_capture

PAGE = 4096
BOUNDARY = 0x2000


def page_row(thread_id, stack, base, words):
    data = bytearray(PAGE)
    for offset, value in words.items():
        data[offset:offset + 8] = struct.pack('<Q', value)
    return (thread_id, stack, base, bytes(data))


def peak_rss_bytes():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024


REGIONS = [Region(0x1000, 0x2000, 0x1000, 'build-a'),
           Region(0x2000, 0x3000, 0x2000, 'build-b')]
RULES = {
    'build-a': [
        (0x1010, 0x1018, 'signal', 0, 8),
        (0x1500, 0x1508, 'call', 8, 16),
        (0x1FF8, 0x2000, 'stop', None, None),
    ],
    'build-b': [
        (0x2000, 0x2008, 'call', 0, 8),
    ],
}
THREADS = [
    ('tid-1', 0x1010, 0x50FF8, 'alternate', (0x40000, 0x43000), (0x50000, 0x52000)),
    ('tid-2', 0x1500, 0x61000, 'main', (0x60000, 0x62000), None),
    ('tid-3', 0x1FFC, 0x70000, 'main', (0x70000, 0x71000), None),
]


def full_pages():
    return [
        page_row('tid-1', 'alternate', 0x50000, {4088: BOUNDARY}),
        page_row('tid-1', 'alternate', 0x51000, {0: 0x40FF8}),
        page_row('tid-1', 'main', 0x40000, {4088: BOUNDARY}),
        page_row('tid-1', 'main', 0x41000, {0: 0x42000}),
        page_row('tid-2', 'main', 0x61000, {8: 0x1800, 16: 0x61008}),
    ]


def acceptance_one():
    print('acceptance 1: signal -> call chain across one region boundary')
    result = unwind_capture(REGIONS, RULES, THREADS, full_pages())
    trace = result['traces'][0]
    for raw, lookup, sp, stack, build, image_offset in trace[1]:
        print('  raw=%#06x lookup=%#06x sp=%#x %-9s %-8s image=%#06x'
              % (raw, lookup, sp, stack, build, image_offset))
    pair = [frame for frame in trace[1] if frame[0] == BOUNDARY]
    assert len(pair) == 2
    print('  raw %#x resolves as %s@%#x (signal) and %s@%#x (call)'
          % (BOUNDARY, pair[0][4], pair[0][5], pair[1][4], pair[1][5]))
    assert (pair[0][1], pair[0][4], pair[0][5]) == (0x2000, 'build-b', 0x2000)
    assert (pair[1][1], pair[1][4], pair[1][5]) == (0x1FFF, 'build-a', 0x1FFF)
    assert trace[2] == 'end'
    assert result['traces'][1][2] == 'invalid-frame'  # saved SP fell back
    assert all(entry[1] == 'none' for entry in result['recapture'])
    print('  chain stops: %s / %s / %s; recapture: all none'
          % tuple(entry[2] for entry in result['traces']))


def acceptance_two():
    print('acceptance 2: same missing pages under two capture policies')
    pages = full_pages()[2:]  # drop both alternate pages of tid-1
    allow = [('tid-1', 'alternate', 0x50000, 0x50800, True),
             ('tid-1', 'alternate', 0x50800, 0x51000, True),
             ('tid-1', 'alternate', 0x51000, 0x52000, True)]
    deny = allow + [('tid-1', 'alternate', 0x50200, 0x50201, False)]
    allowed = unwind_capture(REGIONS, RULES, THREADS, pages,
                             capture_policy=allow)
    denied = unwind_capture(REGIONS, RULES, THREADS, pages,
                            capture_policy=deny)
    assert allowed['traces'] == denied['traces']
    print('  proven chain stops at: %s, missing %s'
          % (allowed['traces'][0][2], allowed['traces'][0][3]))
    print('  allow policy -> %s %s'
          % (allowed['recapture'][0][1], allowed['recapture'][0][2]))
    print('  deny policy  -> %s %s (one denied byte vetoes the set)'
          % (denied['recapture'][0][1], denied['recapture'][0][2]))
    assert allowed['recapture'][0] == (
        'tid-1', 'request', (('alternate', 0x50000), ('alternate', 0x51000)))
    assert denied['recapture'][0] == ('tid-1', 'denied', ())

    # Recapture only the first page; its saved word is valid, so the plan
    # asks for exactly the other page.
    refilled = [full_pages()[0]] + pages
    again = unwind_capture(REGIONS, RULES, THREADS, refilled,
                           capture_policy=allow[2:])
    print('  one page refilled -> %s %s'
          % (again['recapture'][0][1], again['recapture'][0][2]))
    assert again['recapture'][0] == ('tid-1', 'request',
                                     (('alternate', 0x51000),))
    # Refill both original pages: the acceptance-1 chain is back.
    restored = unwind_capture(REGIONS, RULES, THREADS, full_pages())
    assert restored['traces'][0][2] == 'end'
    assert len(restored['traces'][0][1]) == 3
    print('  both pages refilled -> full chain of 3 frames, stop=end')


def acceptance_three():
    print('acceptance 3: 16,384-page one-shot stream')
    regions = [Region(0x1000, 0x2000, 0x1000, 'build-a')]
    rules = {'build-a': [
        (0x1010, 0x1018, 'call', 0, 8),
        (0x1700, 0x1800, 'call', 0, 8),
        (0x1800, 0x1808, 'stop', None, None),
    ]}
    last_base = 0x1000000 + 16_383 * PAGE
    threads = [('tid-scale', 0x1010, 0x1000000, 'main',
                (0x1000000, 0x1000000 + 16_384 * PAGE), None)]
    delivered = []

    def stream():
        for i in range(16_384):
            base = 0x1000000 + i * PAGE
            if i == 0:
                row = page_row('tid-scale', 'main', base,
                               {0: 0x1800, 8: last_base + 8})
            elif i == 16_383:
                row = page_row('tid-scale', 'main', base,
                               {8: 0x1801, 16: last_base + 0x20})
            else:
                row = ('tid-scale', 'main', base, bytes(PAGE))
            delivered.append(i)
            yield row

    before = peak_rss_bytes()
    result = unwind_capture(regions, rules, threads, stream())
    after = peak_rss_bytes()
    trace = result['traces'][0]
    print('  pages consumed from the stream: %d' % len(delivered))
    print('  chain: %d frames, stop=%s, caller sp=%#x (stream-tail page)'
          % (len(trace[1]), trace[2], trace[1][-1][2]))
    print('  peak RSS delta of the call: %.1f MiB (budget 32 MiB)'
          % ((after - before) / 2 ** 20))
    assert len(delivered) == 16_384
    assert trace[2] == 'end' and len(trace[1]) == 3
    assert trace[1][1][2] == last_base + 8
    assert after - before <= 32 << 20


def main():
    acceptance_one()
    acceptance_two()
    acceptance_three()
    print('unwind_capture demo OK')


if __name__ == '__main__':
    main()
