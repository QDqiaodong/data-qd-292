"""Tests for unwind_capture: one-shot stack-page unwinding with
policy-gated recapture.

The scenarios mirror the three acceptance criteria:

1. a signal -> call chain across two adjacent build mappings where the
   signal-restored instruction PC and the call-saved return address are
   the same region boundary, plus an invalid saved-SP step and the legacy
   interfaces' unchanged attribution of the same boundary address;
2. the same fixture with the first recovery point's two pages removed:
   identical proven chains and missing pages under an allow policy and a
   one-byte-deny policy, partial refills, and an independent thread that
   never needs recapture;
3. a 16,384-page generator stream whose caller SP jumps near the stream
   tail, checking the chain, the consumed page count and the peak RSS
   delta, plus duplicate-page and iterator-OSError rejections.
"""
import json
import resource
import struct
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import write_export
from symbols import (
    Frame,
    PackedSymbolLookup,
    Region,
    SymbolLookup,
    pack_export,
    unwind_capture,
)

PAGE = 4096
BOUNDARY = 0x2000


def page_row(thread_id, stack, base, words):
    """Build one stack page row with little-endian words at byte offsets."""
    data = bytearray(PAGE)
    for offset, value in words.items():
        data[offset:offset + 8] = struct.pack('<Q', value)
    return (thread_id, stack, base, bytes(data))


def peak_rss_bytes():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024


def acceptance_regions():
    # Two adjacent build mappings; region offsets equal region starts so
    # image offsets equal PCs and the boundary 0x2000 is shared.
    return [Region(0x1000, 0x2000, 0x1000, 'build-a'),
            Region(0x2000, 0x3000, 0x2000, 'build-b')]


def acceptance_rules():
    return {
        'build-a': [
            (0x1010, 0x1018, 'signal', 0, 8),      # tid-1 top frame
            (0x1500, 0x1508, 'call', 8, 16),       # tid-2 top frame
            (0x1FF8, 0x2000, 'stop', None, None),  # tid-1 frame 3 / tid-3
        ],
        'build-b': [
            (0x2000, 0x2008, 'call', 0, 8),        # tid-1 frame 2
        ],
    }


def acceptance_threads():
    return [
        # main is numerically lower than alternate: the signal recovers
        # downwards into main.
        ('tid-1', 0x1010, 0x50FF8, 'alternate',
         (0x40000, 0x43000), (0x50000, 0x52000)),
        ('tid-2', 0x1500, 0x61000, 'main', (0x60000, 0x62000), None),
        ('tid-3', 0x1FFC, 0x70000, 'main', (0x70000, 0x71000), None),
    ]


def acceptance_pages():
    return [
        # tid-1 signal step: the two words straddle the page boundary.
        page_row('tid-1', 'alternate', 0x50000, {4088: BOUNDARY}),
        page_row('tid-1', 'alternate', 0x51000, {0: 0x40FF8}),
        # tid-1 call step: the two words straddle the page boundary too.
        page_row('tid-1', 'main', 0x40000, {4088: BOUNDARY}),
        page_row('tid-1', 'main', 0x41000, {0: 0x42000}),
        # tid-2: saved SP 0x61008 falls back into the consumed PC slot.
        page_row('tid-2', 'main', 0x61000, {8: 0x1800, 16: 0x61008}),
    ]


TID1_FRAMES = (
    (0x1010, 0x1010, 0x50FF8, 'alternate', 'build-a', 0x1010),
    (0x2000, 0x2000, 0x40FF8, 'main', 'build-b', 0x2000),
    (0x2000, 0x1FFF, 0x42000, 'main', 'build-a', 0x1FFF),
)
TID2_TRACE = ('tid-2',
              ((0x1500, 0x1500, 0x61000, 'main', 'build-a', 0x1500),),
              'invalid-frame', ())
TID3_TRACE = ('tid-3',
              ((0x1FFC, 0x1FFC, 0x70000, 'main', 'build-a', 0x1FFC),),
              'end', ())
MISSING_ALT = (('alternate', 0x50000), ('alternate', 0x51000))


def run_full():
    return unwind_capture(acceptance_regions(), acceptance_rules(),
                          acceptance_threads(), acceptance_pages())


class AcceptanceOneTests(unittest.TestCase):
    def test_signal_call_chain_across_the_shared_boundary(self):
        result = run_full()
        traces = result['traces']
        self.assertEqual(traces[0], ('tid-1', TID1_FRAMES, 'end', ()))
        # The same raw PC 0x2000 appears in two frames with different
        # lookup PC, build and image offset: the signal frame uses the
        # interrupted address directly (build-b side of the boundary),
        # the call frame uses the return address minus one (build-a side).
        boundary_frames = [frame for frame in traces[0][1]
                           if frame[0] == BOUNDARY]
        self.assertEqual(len(boundary_frames), 2)
        signal_frame, call_frame = boundary_frames
        self.assertEqual(signal_frame[1], BOUNDARY)
        self.assertEqual(signal_frame[4:], ('build-b', 0x2000))
        self.assertEqual(call_frame[1], BOUNDARY - 1)
        self.assertEqual(call_frame[4:], ('build-a', 0x1FFF))
        # The signal's two words crossed pages (0x50FF8 / 0x51000) and the
        # recovery landed in the numerically lower main stack; the call's
        # two words crossed pages as well (0x40FF8 / 0x41000).
        self.assertEqual(signal_frame[2], 0x40FF8)
        self.assertEqual(signal_frame[3], 'main')
        # The chain ends on the stop rule covering 0x1FFF.
        self.assertEqual(traces[0][2], 'end')
        # tid-2's saved SP falls back into a consumed slot: no frame is
        # added and no recapture is proposed.
        self.assertEqual(traces[1], TID2_TRACE)
        self.assertEqual(traces[2], TID3_TRACE)
        self.assertEqual(result['recapture'],
                         (('tid-1', 'none', ()),
                          ('tid-2', 'none', ()),
                          ('tid-3', 'none', ())))

    def test_legacy_interfaces_keep_original_pc_attribution(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            exports = {'build-a': [[0x1FF0, 0x2000, 'a_tail']],
                       'build-b': [[0x2000, 0x2010, 'b_head']]}
            catalogs = {}
            for build, rows in exports.items():
                source = root / (build + '.json')
                write_export(source, build, rows)
                catalogs[build] = pack_export(build, source,
                                              root / (build + '.body'))
            regions = acceptance_regions()
            legacy = SymbolLookup({build: root / (build + '.json')
                                   for build in exports})
            # The raw boundary address belongs to build-b by original PC.
            self.assertEqual(
                legacy.resolve(regions, [BOUNDARY]),
                (Frame(BOUNDARY, 'resolved', 'build-b', 'b_head', 0),))
            self.assertEqual(
                legacy.resolve(regions, [BOUNDARY - 1]),
                (Frame(BOUNDARY - 1, 'resolved', 'build-a', 'a_tail', 15),))
            bodies = {build: (root / (build + '.body')).read_bytes()
                      for build in exports}
            packed = PackedSymbolLookup({
                build: (catalogs[build],
                        lambda o, c, build=build: bodies[build][o:o + c])
                for build in exports})
            self.assertEqual(
                packed.resolve(regions, [(BOUNDARY, True)], max_bytes=4096),
                (Frame(BOUNDARY, 'resolved', 'build-b', 'b_head', 0),))


class AcceptanceTwoTests(unittest.TestCase):
    """The first recovery point's two alternate pages are removed."""

    def thinned_pages(self):
        pages = acceptance_pages()
        return [pages[2], pages[3], pages[4]]  # drop both alternate pages

    def allow_policy(self):
        # Page 0x50000 is allowed by two edge-touching byte intervals.
        return [('tid-1', 'alternate', 0x50000, 0x50800, True),
                ('tid-1', 'alternate', 0x50800, 0x51000, True),
                ('tid-1', 'alternate', 0x51000, 0x52000, True)]

    def test_allow_all_vs_single_deny_byte(self):
        base_kwargs = dict(regions=acceptance_regions(),
                           rules=acceptance_rules(),
                           threads=acceptance_threads())
        allow = unwind_capture(pages=self.thinned_pages(),
                               capture_policy=self.allow_policy(),
                               **base_kwargs)
        deny_policy = self.allow_policy() + [
            # One denied byte far from the needed word slots (0x50FF8).
            ('tid-1', 'alternate', 0x50200, 0x50201, False)]
        deny = unwind_capture(pages=self.thinned_pages(),
                              capture_policy=deny_policy, **base_kwargs)
        # Both policies see the identical proven chain and missing pages.
        self.assertEqual(allow['traces'], deny['traces'])
        self.assertEqual(allow['traces'][0],
                         ('tid-1', (TID1_FRAMES[0],), 'missing-pages',
                          MISSING_ALT))
        # The whole group is requestable under the allow policy...
        self.assertEqual(allow['recapture'][0],
                         ('tid-1', 'request', MISSING_ALT))
        # ...but one denied byte vetoes the entire request: no half set.
        self.assertEqual(deny['recapture'][0], ('tid-1', 'denied', ()))
        # The independent threads are unaffected by the policy change.
        self.assertEqual(allow['traces'][1:], (TID2_TRACE, TID3_TRACE))
        self.assertEqual(deny['traces'][1:], (TID2_TRACE, TID3_TRACE))
        self.assertEqual(allow['recapture'][1:],
                         (('tid-2', 'none', ()), ('tid-3', 'none', ())))
        self.assertEqual(deny['recapture'][1:], allow['recapture'][1:])

    def test_one_page_back_valid_word_requests_only_the_other(self):
        pages = [acceptance_pages()[0]] + self.thinned_pages()
        result = unwind_capture(
            acceptance_regions(), acceptance_rules(), acceptance_threads(),
            pages,
            capture_policy=[('tid-1', 'alternate', 0x51000, 0x52000, True)])
        self.assertEqual(result['traces'][0],
                         ('tid-1', (TID1_FRAMES[0],), 'missing-pages',
                          (('alternate', 0x51000),)))
        self.assertEqual(result['recapture'][0],
                         ('tid-1', 'request', (('alternate', 0x51000),)))
        self.assertEqual(result['traces'][1:], (TID2_TRACE, TID3_TRACE))

    def test_one_page_back_invalid_word_keeps_prefix_without_recapture(self):
        # The restored PC word alone proves the step invalid (unmapped
        # interrupted address), even though the SP word is still missing.
        bad_pc = page_row('tid-1', 'alternate', 0x50000, {4088: 0x9000})
        pages = [bad_pc] + self.thinned_pages()
        result = unwind_capture(
            acceptance_regions(), acceptance_rules(), acceptance_threads(),
            pages,
            capture_policy=[('tid-1', 'alternate', 0x51000, 0x52000, True)])
        self.assertEqual(result['traces'][0],
                         ('tid-1', (TID1_FRAMES[0],), 'invalid-frame', ()))
        self.assertEqual(result['recapture'][0], ('tid-1', 'none', ()))
        # Same when the SP word alone proves invalidity (misaligned).
        bad_sp = page_row('tid-1', 'alternate', 0x51000, {0: 0x40FF9})
        pages = [acceptance_pages()[0], bad_sp] + self.thinned_pages()
        result = unwind_capture(
            acceptance_regions(), acceptance_rules(), acceptance_threads(),
            pages, capture_policy=self.allow_policy())
        self.assertEqual(result['traces'][0][2], 'invalid-frame')
        self.assertEqual(result['recapture'][0], ('tid-1', 'none', ()))
        self.assertEqual(result['traces'][1:], (TID2_TRACE, TID3_TRACE))

    def test_refilling_both_pages_restores_the_full_chain(self):
        result = run_full()
        self.assertEqual(result['traces'][0], ('tid-1', TID1_FRAMES, 'end', ()))
        self.assertEqual(result['recapture'][0], ('tid-1', 'none', ()))


class AcceptanceThreeTests(unittest.TestCase):
    def scale_inputs(self):
        regions = [Region(0x1000, 0x2000, 0x1000, 'build-a')]
        rules = {'build-a': [
            (0x1010, 0x1018, 'call', 0, 8),
            (0x1700, 0x1800, 'call', 0, 8),
            (0x1800, 0x1808, 'stop', None, None),
        ]}
        last_base = 0x1000000 + 16_383 * PAGE  # 0x4FFF000
        threads = [('tid-scale', 0x1010, 0x1000000, 'main',
                    (0x1000000, 0x1000000 + 16_384 * PAGE), None)]
        return regions, rules, threads, last_base

    def scale_stream(self, last_base, counter):
        for i in range(16_384):
            base = 0x1000000 + i * PAGE
            if i == 0:
                # The caller's SP is data-driven and jumps to the page
                # nearest the stream tail.
                row = page_row('tid-scale', 'main', base,
                               {0: 0x1800, 8: last_base + 8})
            elif i == 16_383:
                row = page_row('tid-scale', 'main', base,
                               {8: 0x1801, 16: last_base + 0x20})
            else:
                row = ('tid-scale', 'main', base, bytes(PAGE))
            counter.append(i)
            yield row

    def test_16384_page_stream_memory_and_chain(self):
        regions, rules, threads, last_base = self.scale_inputs()
        counter = []
        before = peak_rss_bytes()
        result = unwind_capture(regions, rules, threads,
                                self.scale_stream(last_base, counter))
        after = peak_rss_bytes()
        # Every delivered page object was consumed exactly once.
        self.assertEqual(len(counter), 16_384)
        trace = result['traces'][0]
        self.assertEqual(trace[0], 'tid-scale')
        self.assertEqual(trace[2], 'end')
        self.assertEqual(trace[3], ())
        self.assertEqual(trace[1], (
            (0x1010, 0x1010, 0x1000000, 'main', 'build-a', 0x1010),
            (0x1800, 0x17FF, last_base + 8, 'main', 'build-a', 0x17FF),
            (0x1801, 0x1800, last_base + 0x20, 'main', 'build-a', 0x1800),
        ))
        self.assertEqual(result['recapture'], (('tid-scale', 'none', ()),))
        # The 64 MiB of raw pages never reside in memory at once.
        self.assertLessEqual(after - before, 32 << 20)

    def test_duplicate_page_at_stream_end_rejected(self):
        pages = acceptance_pages()
        pages.append(page_row('tid-2', 'main', 0x61000,
                              {8: 0x1800, 16: 0x61008}))
        with self.assertRaises(ValueError):
            unwind_capture(acceptance_regions(), acceptance_rules(),
                           acceptance_threads(), pages)

    def test_late_page_error_fails_after_unwinding_could_finish(self):
        # The final row has a short payload; tid-1's chain never needs it,
        # but the whole batch must still fail with ValueError.
        pages = acceptance_pages()
        pages.append(('tid-3', 'main', 0x70000, b'\x00' * 8))
        with self.assertRaises(ValueError):
            unwind_capture(acceptance_regions(), acceptance_rules(),
                           acceptance_threads(), pages)

    def test_iterator_oserror_keeps_class_and_next_call_recovers(self):
        class CollectorError(OSError):
            pass

        def broken_stream():
            yield from acceptance_pages()[:2]
            raise CollectorError('collector went away')

        with self.assertRaises(CollectorError):
            unwind_capture(acceptance_regions(), acceptance_rules(),
                           acceptance_threads(), broken_stream())
        recovered = run_full()
        self.assertEqual(recovered['traces'][0],
                         ('tid-1', TID1_FRAMES, 'end', ()))


class StopReasonTests(unittest.TestCase):
    def test_unmapped_initial_pc(self):
        result = unwind_capture(
            acceptance_regions(), acceptance_rules(),
            [('tid-x', 0x9000, 0x70000, 'main', (0x70000, 0x71000), None)],
            [])
        self.assertEqual(result['traces'],
                         (('tid-x', (), 'unmapped', ()),))
        self.assertEqual(result['recapture'], (('tid-x', 'none', ()),))

    def test_no_rule_at_mapped_pc(self):
        result = unwind_capture(
            acceptance_regions(), acceptance_rules(),
            [('tid-x', 0x1200, 0x70000, 'main', (0x70000, 0x71000), None)],
            [])
        self.assertEqual(result['traces'][0],
                         ('tid-x',
                          ((0x1200, 0x1200, 0x70000, 'main', 'build-a',
                            0x1200),),
                          'no-rule', ()))

    def test_signal_rule_on_main_stack_is_invalid(self):
        rules = {'build-a': [(0x1010, 0x1018, 'signal', 0, 8)]}
        result = unwind_capture(
            acceptance_regions(), rules,
            [('tid-x', 0x1010, 0x70000, 'main', (0x70000, 0x71000), None)],
            [])
        self.assertEqual(result['traces'][0][2], 'invalid-frame')
        self.assertEqual(len(result['traces'][0][1]), 1)

    def test_call_return_address_zero_is_invalid(self):
        rules = {'build-a': [(0x1010, 0x1018, 'call', 0, 8)]}
        pages = [page_row('tid-x', 'main', 0x70000, {0: 0, 8: 0x70800})]
        result = unwind_capture(
            acceptance_regions(), rules,
            [('tid-x', 0x1010, 0x70000, 'main', (0x70000, 0x71000), None)],
            pages)
        self.assertEqual(result['traces'][0][2], 'invalid-frame')

    def test_word_slot_outside_stack_is_invalid(self):
        rules = {'build-a': [(0x1010, 0x1018, 'call', 0, 4096)]}
        # sp + 4096 + 8 leaves the one-page main stack.
        result = unwind_capture(
            acceptance_regions(), rules,
            [('tid-x', 0x1010, 0x70000, 'main', (0x70000, 0x71000), None)],
            [])
        self.assertEqual(result['traces'][0][2], 'invalid-frame')

    def test_frame_limit_skips_the_256th_step(self):
        regions = [Region(0x1000, 0x2000, 0x1000, 'build-a')]
        rules = {'build-a': [(0x1010, 0x1018, 'call', 0, 8)]}
        threads = [('tid-x', 0x1010, 0x80000, 'main',
                    (0x80000, 0x81000), None)]
        words = {}
        for k in range(255):
            words[16 * k] = 0x1011                 # saved PC -> same rule
            words[16 * k + 8] = 0x80000 + 16 * (k + 1)
        # Frame 256's own slots would be invalid (return address zero);
        # they must never be examined.
        words[16 * 255] = 0
        words[16 * 255 + 8] = 0x80000
        pages = [page_row('tid-x', 'main', 0x80000, words)]
        result = unwind_capture(regions, rules, threads, pages)
        trace = result['traces'][0]
        self.assertEqual(trace[2], 'limit')
        self.assertEqual(len(trace[1]), 256)
        self.assertEqual(trace[1][-1],
                         (0x1011, 0x1010, 0x80000 + 16 * 255, 'main',
                          'build-a', 0x1010))
        self.assertEqual(result['recapture'], (('tid-x', 'none', ()),))

    def test_256th_frame_stop_or_no_rule_are_not_limit(self):
        regions = [Region(0x1000, 0x2000, 0x1000, 'build-a')]
        rules = {'build-a': [(0x1010, 0x1018, 'call', 0, 8),
                             (0x1800, 0x1808, 'stop', None, None)]}
        threads = [('tid-x', 0x1010, 0x80000, 'main',
                    (0x80000, 0x81000), None)]
        for saved_pc, reason in ((0x1801, 'end'), (0x1201, 'no-rule')):
            words = {}
            for k in range(254):
                words[16 * k] = 0x1011
                words[16 * k + 8] = 0x80000 + 16 * (k + 1)
            words[16 * 254] = saved_pc             # frame 256's raw PC
            words[16 * 254 + 8] = 0x80000 + 16 * 255
            pages = [page_row('tid-x', 'main', 0x80000, words)]
            result = unwind_capture(regions, rules, threads, pages)
            trace = result['traces'][0]
            self.assertEqual(trace[2], reason)
            self.assertEqual(len(trace[1]), 256)

    def test_both_missing_words_on_one_page_listed_once(self):
        rules = {'build-a': [(0x1010, 0x1018, 'call', 0, 8)]}
        result = unwind_capture(
            acceptance_regions(), rules,
            [('tid-x', 0x1010, 0x70100, 'main', (0x70000, 0x71000), None)],
            [])
        self.assertEqual(result['traces'][0][2:], ('missing-pages',
                                                   (('main', 0x70000),)))
        self.assertEqual(result['recapture'][0][1], 'denied')  # no policy

    def test_call_chain_stays_on_the_alternate_stack(self):
        regions = [Region(0x1000, 0x2000, 0x1000, 'build-a')]
        rules = {'build-a': [(0x1010, 0x1018, 'call', 0, 8),
                             (0x1800, 0x1808, 'stop', None, None)]}
        threads = [('tid-x', 0x1010, 0x50000, 'alternate',
                    (0x40000, 0x41000), (0x50000, 0x51000))]
        pages = [page_row('tid-x', 'alternate', 0x50000,
                          {0: 0x1801, 8: 0x50800})]
        result = unwind_capture(regions, rules, threads, pages)
        trace = result['traces'][0]
        self.assertEqual(trace[2], 'end')
        self.assertEqual([frame[3] for frame in trace[1]],
                         ['alternate', 'alternate'])

    def test_signal_saved_sp_may_equal_current_sp(self):
        regions = [Region(0x1000, 0x2000, 0x1000, 'build-a')]
        rules = {'build-a': [(0x1010, 0x1018, 'signal', 0, 8),
                             (0x1800, 0x1808, 'stop', None, None)]}
        threads = [('tid-x', 0x1010, 0x50000, 'alternate',
                    (0x40000, 0x41000), (0x50000, 0x51000))]
        pages = [page_row('tid-x', 'alternate', 0x50000,
                          {0: 0x1800, 8: 0x50000})]
        # Saved SP equals the current SP: legal for signal (no monotonic
        # rule), but 0x50000 is in the alternate stack, not main...
        result = unwind_capture(regions, rules, threads, pages)
        self.assertEqual(result['traces'][0][2], 'invalid-frame')
        # ...while the same value inside main unwinds.
        pages = [page_row('tid-x', 'alternate', 0x50000,
                          {0: 0x1800, 8: 0x40000})]
        result = unwind_capture(regions, rules, threads, pages)
        trace = result['traces'][0]
        self.assertEqual(trace[2], 'end')
        self.assertEqual(trace[1][1],
                         (0x1800, 0x1800, 0x40000, 'main', 'build-a', 0x1800))


class ValidationTests(unittest.TestCase):
    def valid(self, **overrides):
        kwargs = dict(regions=acceptance_regions(),
                      rules=acceptance_rules(),
                      threads=acceptance_threads(),
                      pages=acceptance_pages(),
                      capture_policy=())
        kwargs.update(overrides)
        return kwargs

    def assertValueError(self, **overrides):
        with self.assertRaises(ValueError):
            unwind_capture(**self.valid(**overrides))

    def test_region_validation(self):
        self.assertValueError(regions=(Region(0, 16, 0, 'build-a'),
                                       Region(8, 20, 0, 'build-a')))
        self.assertValueError(regions=(Region(8, 8, 0, 'build-a'),))
        self.assertValueError(regions=(Region(0, 16, -1, 'build-a'),))
        self.assertValueError(regions=(Region(0, 16, 0, 'bad build!'),))
        # Last mapped byte's image offset would leave the u64 range.
        self.assertValueError(regions=(Region(0, 16, 2 ** 64 - 8, 'build-a'),))
        self.assertValueError(regions=(Region(0, 2, 2 ** 64 - 1, 'build-a'),))
        self.assertValueError(regions=[Region(0, 2, 2 ** 64 - 2, 'build-a')]
                              * 2049)
        # The boundary itself is still legal.
        result = unwind_capture(
            [Region(0, 2, 2 ** 64 - 2, 'build-a')], {},
            [('t', 0, 0x1000, 'main', (0x1000, 0x2000), None)], [])
        self.assertEqual(result['traces'][0][2], 'no-rule')

    def test_rule_validation(self):
        base = {'build-a': [(0x1010, 0x1018, 'call', 0, 8)]}
        self.assertValueError(rules={'build-a': [(0x1010, 0x1018, 'call', 0, 8),
                                                 (0x1017, 0x1020, 'stop',
                                                  None, None)]})
        self.assertValueError(rules={'build-a': [(0x1010, 0x1018, 'stop', 0, 8)]})
        self.assertValueError(rules={'build-a': [(0x1010, 0x1018, 'call', 8, 8)]})
        self.assertValueError(rules={'build-a': [(0x1010, 0x1018, 'call', 4, 8)]})
        self.assertValueError(rules={'build-a': [(0x1010, 0x1018, 'call', 0, 4104)]})
        self.assertValueError(rules={'build-a': [(0x1010, 0x1018, 'call', True, 8)]})
        self.assertValueError(rules={'build-a': [(0x1010, 0x1018, 'jump', 0, 8)]})
        self.assertValueError(rules={'build-a': [(0x1018, 0x1010, 'call', 0, 8)]})
        self.assertValueError(rules={'bad build!': base['build-a']})
        self.assertValueError(rules={('b%d' % i): [] for i in range(65)})
        self.assertValueError(rules={'build-a': [
            (i * 8, i * 8 + 8, 'stop', None, None) for i in range(32769)]})
        # A rule interval may end exactly at 2**64.
        result = unwind_capture(
            acceptance_regions(),
            {'build-a': [(0x1010, 2 ** 64, 'stop', None, None)]},
            [('t', 0x1010, 0x1000, 'main', (0x1000, 0x2000), None)], [])
        self.assertEqual(result['traces'][0][2], 'end')

    def test_thread_validation(self):
        # Pages are cleared so a failure can only come from thread
        # validation itself (the stock pages reference the stock tids).
        def bad(rows):
            self.assertValueError(threads=rows, pages=[])

        bad([])
        bad(acceptance_threads() * 11)  # 33 rows
        bad([('t', 0x1010, 0x1000, 'main', (0x1000, 0x2000), None),
             ('t', 0x1010, 0x1000, 'main', (0x1000, 0x2000), None)])
        bad([('t', 0x1010, 0x1004, 'main', (0x1000, 0x2000), None)])
        bad([('t', 0x1010, 0x2000, 'main', (0x1000, 0x2000), None)])
        bad([('t', 0x1010, 0x1000, 'alternate', (0x1000, 0x2000), None)])
        bad([('t', 0x1010, 0x1000, 'main', (0x1000, 0x2000), (0x1800, 0x2800))])
        bad([('t', 0x1010, 0x1000, 'main', (0x1008, 0x2000), None)])
        bad([('t', True, 0x1000, 'main', (0x1000, 0x2000), None)])
        bad([('t', 0x1010, True, 'main', (0x1000, 0x2000), None)])
        # The last in-stack slot is still legal: sp + 8 == stack end.
        result = unwind_capture(
            [], {},
            [('t', 0, 0x1FF8, 'main', (0x1000, 0x2000), None)], [])
        self.assertEqual(result['traces'][0][2], 'unmapped')
        # A stack interval may end exactly at 2**64.
        result = unwind_capture(
            [], {},
            [('t', 0, 2 ** 64 - 4096, 'main', (2 ** 64 - 4096, 2 ** 64), None)],
            [])
        self.assertEqual(result['traces'][0][2], 'unmapped')

    def test_page_validation(self):
        self.assertValueError(pages=[('tid-1', 'main', 0x40000, b'x' * 4095)])
        self.assertValueError(pages=[('tid-1', 'main', 0x40000,
                                      bytearray(4096))])
        self.assertValueError(pages=[('tid-1', 'main', 0x40008,
                                      bytes(4096))])
        self.assertValueError(pages=[('tid-1', 'main', 0x43000,
                                      bytes(4096))])
        self.assertValueError(pages=[('tid-9', 'main', 0x40000,
                                      bytes(4096))])
        self.assertValueError(pages=[('tid-2', 'alternate', 0x60000,
                                      bytes(4096))])
        self.assertValueError(pages=[('tid-1', 'main', 0x40000, bytes(4096)),
                                     ('tid-1', 'alternate', 0x50000,
                                      bytes(4096))])
        self.assertValueError(pages=[('tid-1', 'main', 0x41000, bytes(4096)),
                                     ('tid-1', 'main', 0x40000, bytes(4096))])
        self.assertValueError(pages=[('tid-1', 'main', True, bytes(4096))])

    def test_page_count_limit(self):
        regions, rules, threads, last_base = AcceptanceThreeTests.scale_inputs(
            self)
        # One extra page beyond 16,384: extend the stack by one page.
        threads = [('tid-scale', 0x1010, 0x1000000, 'main',
                    (0x1000000, 0x1000000 + 16_385 * PAGE), None)]

        def stream():
            for i in range(16_385):
                yield ('tid-scale', 'main', 0x1000000 + i * PAGE, bytes(PAGE))

        with self.assertRaises(ValueError):
            unwind_capture(regions, rules, threads, stream())

    def test_policy_validation(self):
        self.assertValueError(capture_policy=[('tid-1', 'main', 0x40000,
                                               0x41000, 1)])
        self.assertValueError(capture_policy=[('tid-9', 'main', 0x40000,
                                               0x41000, True)])
        self.assertValueError(capture_policy=[('tid-1', 'main', 0x40000,
                                               0x43001, True)])
        self.assertValueError(capture_policy=[('tid-1', 'main', 0x41000,
                                               0x40000, True)])
        self.assertValueError(capture_policy=[('tid-2', 'alternate', 0x60000,
                                               0x61000, True)])
        self.assertValueError(capture_policy=[('tid-1', 'main', True,
                                               0x41000, True)])
        self.assertValueError(
            capture_policy=[('tid-1', 'main', 0x40000, 0x40008, True)] * 4097)


if __name__ == '__main__':
    unittest.main()
