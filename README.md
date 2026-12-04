# Build-aware crash symbol lookup

`SymbolLookup.resolve(regions, addresses)` takes a captured process map and a sequence of instruction addresses. It finds each mapped region, translates the address by that region's image offset, and queries a local JSON symbol export for the exact build ID. It returns frames in input order with a status and attribution. Unmapped addresses, gaps inside a known build and missing or invalid exports have distinct statuses.

Regions and symbols use half-open, non-overlapping integer ranges. A region `(start, end, offset, build)` maps `start` to `offset`. Exports contain `{"build":"build-a","symbols":[[64,80,"decode"]]}`. Lookups read each referenced export at most once per capture. The API consumes externally captured mappings and pre-extracted symbols. It has no native binary parser, process capture agent or symbol fetching service.

## Packed archives for a byte budget

`pack_export(build, source, destination) -> bytes` converts a local JSON export into two artefacts:

* `destination` holds the **archive body**, a concatenation of byte ranges.
* the return value is a separate **catalog**, which the caller saves. The catalog carries the build identity, symbol intervals and one descriptor per range (body offset, length, SHA-256). It never carries names.

The body is at most the total UTF-8 size of all names plus 2 MiB, the catalog is at most 1 MiB, and the body is split into at most 8,192 ranges of 1–16,384 bytes. A query needs at most three complete ranges per address (24 KiB). A gap is proved from the catalog alone, so it costs no body read; a name costs one verified range read. The archive needs no source JSON once the catalog has been parsed.

`PackedSymbolLookup(registry)` maps build IDs to `(catalog_bytes, read_at)`, where `read_at(offset, count)` returns exactly `count` bytes from that build's body or raises `OSError`.

* `dependencies(build, image_offset)` returns the complete ranges a response needs, `()` for a gap proved by the catalog, or `None` when the exact build's catalog is missing. It only reads the catalog.
* `resolve(regions, requests, max_bytes=...)` takes 1–12 `(pc, critical)` requests, picks the subset of frames to pre-reserve (maximising critical frames, then total frames, then original request order), reads each selected range at most once, and returns frames in request order. Frames that do not fit are `over budget`; frames whose range read is short, mistyped, corrupt or raises `OSError` are `symbols unavailable`; other selected frames still resolve. Nothing read is cached, so a repaired body resolves on a later call.

### Minimal example

```python
import json
from pathlib import Path
from symbols import PackedSymbolLookup, Region, pack_export

source = Path('server-a.json')    # {"build":"build-a","symbols":[[64,80,"decode"]]}
body = Path('server-a.body')
Path('server-a.json').write_text(
    json.dumps({'build': 'build-a', 'symbols': [[64, 80, 'decode']]}))
catalog = pack_export('build-a', source, body)          # save the catalog separately

payload = body.read_bytes()
index = PackedSymbolLookup({'build-a': (catalog, lambda o, c: payload[o:o + c])})
region = Region(0x400000, 0x4000c0, 64, 'build-a')

print(index.dependencies('build-a', 69))                # ranges to pre-reserve
frames = index.resolve([region], [(0x400005, True), (0x410000, False)],
                       max_bytes=512)
for frame in frames:
    print(frame.pc, frame.status, frame.symbol, frame.displacement)
```

### Reading a frame

| `status` | meaning |
| --- | --- |
| `resolved` | `symbol` and `displacement` are the export's exact values |
| `symbol gap` | the image offset lies between symbols for this exact build |
| `symbols unavailable` | the build's catalog was never registered, was misregistered, or a needed range read failed |
| `over budget` | this frame was not selected under `max_bytes`; no body was spent on it |
| `unmapped` | no captured region covers the address |

`dependencies()` returning `None` marks a missing build (its frames become `symbols unavailable`); `()` marks a catalog-proved gap (`symbol gap`), which is returned even at zero budget.

## Three independent volumes with per-volume quotas

`protect_archive(build, catalog, body, destination) -> bytes` stores one `pack_export` build across three volume files in a new directory `destination` (parent must exist, target must not exist): it writes `volume-0.bin`, `volume-1.bin` and `volume-2.bin` and returns the **layout bytes** (at most 2 MiB), which the caller saves separately and which bind the build and the exact catalog. The catalog and layout can be kept away from the volumes; reopening needs neither the original body nor the export JSON.

Each logical range is encoded with three distinct pair paths (each path uses 1–2 complete fragments on two different volumes, totaling the range length), so any one volume may be offline and every range still has a path on the other two. A deterministic balanced placement keeps the sum of the three file lengths at most `2*N` and every file at most `ceil(2*(N+L)/3)` (`N` = body length, `L` = longest logical range). The layout records the declared volume lengths, every physical fragment's SHA-256 and the published paths; fragments on one volume never overlap. Source length, contiguous range tiling and every range digest are verified while storing; bad content/catalog/layout raises `ValueError`, local I/O errors stay `OSError`, and a failed/new-target attempt leaves no directory behind (an existing target is rejected and untouched).

`ProtectedSymbolLookup(build, catalog, layout)` validates the binding, declared boundaries, path structure, overlaps and the single-volume-offline guarantee at construction; it never reads a volume.

* `routes(image_offset)` returns the published recovery paths for the containing logical range as tuples of complete fragment identities `(volume, offset, count)` in reconstruction order, or `()` for a catalog-proved gap.
* `resolve(requests, *, readers, byte_limits)` takes 1–12 `(image_offset, critical)` rows (positions are frame identity; booleans are required for `critical`, and integer quotas reject booleans). `readers`/`byte_limits` are three elements by volume; a reader is `read_at(offset, count)` or `None` (that volume declared offline); each quota is an integer in 0–192 KiB and is supplied even for an offline volume. All inputs are validated and the optimal reservation is decided before any reader call. The planner maximizes selected critical frames, then selected frames, then earliest request positions, and among equal sets minimizes union physical bytes then the lexicographically smallest sorted fragment-identity tuple; per-volume quotas count the merged unique fragments. It then reads each selected fragment at most once (failures are billed and isolated to the ranges depending on that fragment) and returns `(status, symbol, displacement)` tuples in request order. `resolved` carries the exact name and offset-to-symbol displacement; `symbol gap` (catalog hole), `symbols unavailable` (no fully-online path or a read/digest failure) and `over budget` (had an online path but lost the reservation) carry empty name and zero displacement.

The full acceptance walkthrough (three real 15,903-byte ranges, both quota groups with independent `routes()` enumeration, the order tie-break, the three fragment fault modes and ledgers, the empty and 65,536-symbol archives, mismatch/validation checks) is `python3 -B protected_demo.py`; the runnable test suite is `python3 -B -m unittest test_protected`.

### Minimal runnable example: recover from two volumes

```python
import json
import tempfile
from pathlib import Path

from symbols import ProtectedSymbolLookup, pack_export, protect_archive

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    build = 'demo-three-vol'

    # Synthetic export produced by the same pack_export contract.
    export = root / 'export.json'
    body = root / 'build.body'
    export.write_text(json.dumps({'build': build, 'symbols': [
        [0, 16, 'decode'], [100, 120, 'encode']]}), encoding='utf-8')
    catalog = pack_export(build, export, body)          # save the catalog
    volumes = root / 'volumes'
    layout = protect_archive(build, catalog, body, volumes)  # save the layout

    # The caller owns mounting/distribution.  A reader reads one volume file;
    # pass None for a volume that is declared offline for this batch.
    def volume_reader(volume):
        data = (volumes / f'volume-{volume}.bin').read_bytes()
        return lambda offset, count: data[offset:offset + count]

    lookup = ProtectedSymbolLookup(build, catalog, layout)
    requests = [(5, True), (105, False), (999, False)]  # two symbols + a hole

    # Volume 2 offline: each range still has a path on volumes 0 and 1.
    frames = lookup.resolve(
        requests,
        readers=[volume_reader(0), volume_reader(1), None],
        byte_limits=(192 * 1024, 192 * 1024, 0))
    for request, frame in zip(requests, frames):
        print(request, frame)
    # (5, ('resolved', 'decode', 5))
    # (105, ('resolved', 'encode', 5))
    # (999, ('symbol gap', '', 0))

    # Quotas smaller than any complete fragment: symbol frames are
    # 'over budget' and no reader is called; the catalog hole stays a gap.
    tight = lookup.resolve(
        requests,
        readers=[volume_reader(0), volume_reader(1), None],
        byte_limits=(1, 1, 0))
    print([frame[0] for frame in tight])
    # ['over budget', 'over budget', 'symbol gap']

    # Only one volume survives: every published path spans two volumes, so
    # there is no fully-online path -> 'symbols unavailable' (not a gap).
    degraded = lookup.resolve(
        requests,
        readers=[volume_reader(0), None, None],
        byte_limits=(192 * 1024, 0, 0))
    print([frame[0] for frame in degraded])
    # ['symbols unavailable', 'symbols unavailable', 'symbol gap']
```

## Capture diagnosis under clock uncertainty

`diagnose_capture(clock_bounds, observations, samples, *, pairs=())` attributes one batch of records from the *same* process capture. The mapping records and the sampled crash frames may have been collected by different collectors, so a frame's reference time is its sample tick plus one shared clock-domain offset chosen from a closed integer range. It needs no symbol names and never touches the legacy lookup interfaces.

Inputs:

* `clock_bounds`: 1–64 `{domain: (lo, hi)}`; domain keys use the same build-id grammar. Every frame of one domain in the batch shares one offset from `[lo, hi]`; domains are independent.
* `observations`: up to 65,536 rows `(time_start, time_end, pc_start, pc_end, build, image_start)`. Time and address intervals are half-open; a valid `build` maps every covered `pc` to `(build, image_start + pc - pc_start)`; `(None, None)` is a collector-confirmed unmapped box; uncovered spacetime is unknown. Two boxes overlapping in **both** dimensions invalidate the whole batch (edge touching is legal), even when the overlap hits no frame.
* `samples`: 1–32,768 `(domain, tick, pc)` rows; the row position is the frame identity (duplicate content is allowed).
* `pairs`: up to 64 `(left, right)` frame positions, including self, repeated and reversed requests.

The return value is `{'frames': (...), 'groups': (...), 'pairs': (...)}`, all tuple-valued:

* `frames[i] = (status, locations, has_unknown, has_unmapped)`. `locations` is the sorted deduped tuple of every reachable `(build, image_offset)`; the two flags say whether some allowed offset is unknown or confirmed unmapped. Status is `exact` (every offset reaches the same location), `unmapped` (every offset is confirmed unmapped), `unknown` (any offset is unknown — candidate locations and the unmapped flag are still reported), or `ambiguous` (the remaining mixed/multiple-location cases).
* `groups` is the maximal merge partition the rollup can count directly: each group is a sorted tuple of positions, groups are ordered by first position, and every frame appears once.
* `pairs[k] = (status, witness)` in request order. `same` means both frames are definitely mapped to equal locations under **every** joint calibration (`witness` is `None`); `different` carries the earliest counterexample `(left_offset, right_offset)` — the shared offset `(o, o)` inside one domain (smallest integer `o`), or the lexicographically smallest independent `(o_left, o_right)` across domains; `insufficient` means neither universal agreement nor a definite counterexample was proven.

### When frames may merge across clock domains

Within one domain the offset is a **single shared variable**, so two frames merge whenever their attribution agrees at every allowed offset — even when the common location changes with the calibration (for example both frames switch from `build-a`/5 to `build-b`/5 at the same calibration point). Splitting one evidence record into two edge-touching rows does not change the result. Across domains the offsets are chosen independently, so alignment in the reference timeline cannot be assumed: only frames that are each `exact` at the **same deterministic** `(build, image_offset)` may share a group. A frame with any unknown or confirmed-unmapped offset can never prove a merge and stays in its own group.

`insufficient` is the honest third outcome: an unknown gap does not prove a difference, and two frames that are both confirmed unmapped do not contradict each other. Add the missing evidence and call again — the function is stateless, and a batch rejected with `ValueError` (bad fields, overlapping boxes, or more than 131,072 counted frame/observation intersections) does not affect later calls.

### Minimal runnable example

```python
from symbols import diagnose_capture


def ob(t0, t1, p0, p1, build, image_start):
    return (t0, t1, p0, p1, build, image_start)


# One domain: the batch offset is any integer in [0, 1000].
bounds = {'clk': (0, 1000)}
observations = [
    ob(0, 150, 0x1000, 0x1010, 'build-a', 0),   # frame 0, split record part 1
    ob(150, 300, 0x1000, 0x1010, 'build-a', 0),  # edge-touching part 2
    ob(300, 2000, 0x1000, 0x1010, 'build-b', 0),
    ob(0, 300, 0x2000, 0x2010, 'build-a', 0),    # frame 1 switches with frame 0
    ob(300, 2000, 0x2000, 0x2010, 'build-b', 0),
    ob(0, 200, 0x3000, 0x3010, 'build-a', 0),    # frame 2 changes early...
    ob(200, 2000, 0x3000, 0x3010, 'build-b', 0), # ...and differs on [200, 300)
]
samples = [('clk', 0, 0x1005), ('clk', 0, 0x2005), ('clk', 0, 0x3005)]

result = diagnose_capture(bounds, observations, samples,
                          pairs=[(0, 1), (0, 2)])
print(result['frames'])
# (('ambiguous', (('build-a', 5), ('build-b', 5)), False, False),
#  ('ambiguous', (('build-a', 5), ('build-b', 5)), False, False),
#  ('ambiguous', (('build-a', 5), ('build-b', 5)), False, False))
print(result['groups'])          # ((0, 1), (2,))
print(result['pairs'])
# (('same', None), ('different', (200, 200)))

# Move frame 1 to its own domain: independent offsets destroy the proof of
# alignment, so the group splits and the earliest cross-domain witness is
# the lexicographically smallest (left_offset, right_offset).
cross = diagnose_capture(
    {'clk-a': (0, 1000), 'clk-b': (0, 1000)},
    observations,
    [('clk-a', 0, 0x1005), ('clk-b', 0, 0x2005), ('clk-a', 0, 0x3005)],
    pairs=[(0, 1)])
print(cross['groups'])           # ((0,), (1,), (2,))
print(cross['pairs'])            # (('different', (0, 300)),)

# An unknown gap beside an otherwise equal deterministic frame yields
# insufficient rather than a difference.
uncertain = diagnose_capture(
    {'clk': (0, 10)},
    [ob(5, 20, 0x1000, 0x1010, 'build-a', 0),   # frame 0 unknown at offsets 0..4
     ob(0, 20, 0x2000, 0x2010, 'build-a', 0)],  # frame 1 exact (build-a, 5)
    [('clk', 0, 0x1005), ('clk', 0, 0x2005)],
    pairs=[(0, 1)])
print(uncertain['frames'][0])    # ('unknown', (('build-a', 5),), True, False)
print(uncertain['pairs'])        # (('insufficient', None),)
```

The same scenario with assertions and printed values is runnable as
`python3 -B diagnose_demo.py`; the 8,000-group / 24,000-frame scale gate
(including the 65,536-observation variant) is `python3 -B bench_diagnose.py`,
which asserts the exact candidates, the 16,000 groups and the first/last
counterexamples and reports the call elapsed time (well under 8 s here).

## Stack-page unwinding with policy-gated recapture

`unwind_capture(regions, rules, threads, pages, *, capture_policy=())` reconstructs the provable call chain of every crashed thread in one immutable incident snapshot. The duty side has the crashed threads' registers, the exact-build mappings and a small set of unwind rules; stack pages arrive from an offline collector as a one-shot stream that may have gaps. The caller — not this function — performs any actual capture.

Inputs:

* `regions`: 0–2,048 `Region` mappings (half-open, non-overlapping, any order). The last mapped byte's image offset must stay inside unsigned 64 bits.
* `rules`: up to 64 build IDs mapped to at most 32,768 rows in total, each `(start, end, kind, pc_delta, sp_delta)` selecting a rule by a non-overlapping half-open image interval (the end may be `2**64`). `kind` is `stop` (both deltas `None`), `call` or `signal` (two distinct 8-byte multiples in 0–4,096 locating the PC and SP word slots relative to the current SP).
* `threads`: 1–32 rows `(thread_id, pc, sp, active, main, alternate)`, answered in submission order. `main`/`alternate` are page-aligned non-empty half-open stack intervals (`alternate` may be `None`; the two never overlap), `active` names a declared stack, and the initial `sp` is 8-aligned with a full slot inside the active stack.
* `pages`: a one-shot iterable of at most 16,384 rows `(thread_id, stack, base, data)` — page-aligned `base`, exactly 4,096 `bytes`, the whole page inside the declared stack, rows ordered by thread position, `alternate` before `main`, ascending base, no repeats. Each stack word is an 8-byte little-endian unsigned integer. Pages are distinguished by thread identity.
* `capture_policy`: 0–4,096 rows `(thread_id, stack, start, end, allowed)` of byte ranges inside the declared stack (overlaps and any order are fine). A page may be newly captured only when every byte is covered by an allowed range and no byte falls in a denied range. The policy constrains new captures only; pages already delivered unwind regardless.

The return value is `{'traces': (...), 'recapture': (...)}` with one entry per thread in input order:

* `traces[i] = (thread_id, frames, reason, missing_pages)`. `frames` runs from the top frame towards callers as `(raw_pc, lookup_pc, sp, stack, build, image_offset)` tuples. The initial `lookup_pc` equals `raw_pc`; a `call` step looks the next frame up at its saved return address minus one, while a `signal` step (only `alternate` → `main`, possibly to a lower SP) uses the interrupted instruction address directly — so one raw PC can legitimately appear under two builds. `reason` is `unmapped` (initial PC unmapped, no frames), `no-rule`, `end` (a `stop` rule), `limit` (256 frames delivered; the 256th frame's step is never inspected), `invalid-frame` (the rule cannot run on this stack, a needed slot leaves the stack, or one already-obtained word alone proves the step invalid — the proven prefix is kept), or `missing-pages` (a word was never captured and nothing proves the step invalid; `missing_pages` lists the step's deduplicated `(stack, base)` pages in ascending order, and is `()` for every other reason).
* `recapture[i] = (thread_id, decision, requested_pages)`. The plan is all-or-nothing per recovery point: `request` carries the complete missing set when every page is allowed, `denied` carries `()` when at least one page is not fully allowed (no half-set is ever proposed), and `none` means the trace does not need pages.

Invalid metadata or page-stream content (bad rows, repeats, over-limit counts, order violations) raises `ValueError` even when unwinding could have finished earlier; an `OSError` raised by the page iterator keeps its class and fails the whole batch without partial results. The call is stateless: re-invoke it with the original pages plus newly captured ones to continue a blocked trace. Pages stream through a temporary file that is cleaned up on success or failure, so processing 16,384 pages (64 MiB) adds well under 32 MiB of peak RSS.

### Minimal runnable example

```python
from symbols import Region, unwind_capture

regions = [Region(0x1000, 0x2000, 0x1000, 'build-a')]
rules = {'build-a': [(0x1010, 0x1018, 'call', 0, 8),
                     (0x1800, 0x1808, 'stop', None, None)]}
threads = [('worker', 0x1010, 0x50100, 'main', (0x50000, 0x52000), None)]

def page(base, words):
    data = bytearray(4096)
    for offset, value in words.items():
        data[offset:offset + 8] = value.to_bytes(8, 'little')
    return ('worker', 'main', base, bytes(data))

# The page holding both word slots has not been captured yet.
first = unwind_capture(regions, rules, threads, [])
print(first['traces'][0][2:])   # ('missing-pages', (('main', 327680),))

# A single denied byte inside a needed page vetoes the whole request:
# the recapture plan never proposes a partial set.
policy = [('worker', 'main', 0x50000, 0x51000, True),
          ('worker', 'main', 0x50200, 0x50201, False)]
print(unwind_capture(regions, rules, threads, [],
                     capture_policy=policy)['recapture'][0][1:])
# ('denied', ())

# Fully allowed: the plan asks for exactly the missing page.
policy = policy[:1]
second = unwind_capture(regions, rules, threads, [], capture_policy=policy)
print(second['recapture'][0][1:])   # ('request', (('main', 327680),))

# The caller captures that page and re-runs with old + new pages.
captured = page(0x50000, {0x100: 0x1801, 0x108: 0x51000})
third = unwind_capture(regions, rules, threads, [captured])
print(third['traces'][0][2])        # 'end'
print(len(third['traces'][0][1]))   # 2
```

The full acceptance walkthrough (the boundary-PC signal/call chain, both recapture decisions over the same missing pages, and the 16,384-page run with its consumed-page count and peak RSS delta) is `python3 -B unwind_demo.py`; the runnable test suite is `python3 -B -m unittest test_unwind`.

## Linker-provenance sampling filters

`RewriteCapture(regions, origins, rewrites, installed)` fixes one process address map and the linker's provenance evidence. After construction it can be queried repeatedly; the object never touches symbol names.

* `regions`: 0–2,048 `Region` mappings (half-open, non-overlapping, any order). `Region.build` may differ from the logical source build.
* `origins`: 0–8,192 `(build, image_start, width)` logical source blocks; the row index is the block ID. `width` is 1–64 bytes; ranges inside one build may touch but not overlap.
* `rewrites`: 0–8,192 `(width, parents)` rows numbered after the origins. Parent IDs must name earlier, equally wide blocks; `parents` holds 1–16 distinct entries and one `None` branch means that branch's evidence was lost. Total blocks ≤ 32,768 and parent entries ≤ 131,072. Every relative byte of a rewrite inherits the same relative byte of all parents. Several rewrite paths back to one origin count once.
* `installed`: 0–8,192 `(pc_start, block)` rows naming the block copies the collector can actually see. A block may load at several virtual addresses; each copy is an independent sample. The half-open block interval must sit inside one region and never overlap another installed copy. Addresses in a region but not installed have no provenance and never enter a filter.

`attribute(pcs)` returns `(status, locations)` per PC in submission order. `locations` is the sorted deduped tuple of every evidenced `(build, image_offset)`, with the PC's offset inside the loaded block. `unmapped` means no region; `unknown` means inside the map but uninstalled, or a loaded block with any missing parent branch (known locations are still reported); otherwise `exact` for one source and `ambiguous` for several.

`plan(subscriptions)` turns 0–8 subscriptions `(reader_id, slots, wants)` into collector filters. `wants` are `(origin, lo, hi)` half-open byte ranges of one origin (non-overlapping and edge-touching allowed within a subscription, order preserved). A virtual byte is collectable if and only if it belongs to a loaded block, that block's evidence is complete, and **every** possible source byte is selected by this same subscription. A subscription keeps shared bytes its own evidence covers even when one sample still cannot be split to a single origin.

Each result is `(reader_id, status, ranges, needed_slots, coverage)` in input order:

* `ready` carries the complete tuple of merged half-open virtual `(start, end)` ranges (an empty tuple is still `ready`).
* `slot-limit` means the necessary ranges exceed `slots`; nothing is published (`ranges == ()`), and truncating or skipping a gap is never allowed.
* `needed_slots` always reports the full range count before any slot limit.
* `coverage` returns `(full, partial, blocked, absent)` byte counts per `wants` row (also before the slot limit). For each selected source byte, count every loaded virtual byte whose provenance can reach it: no copy is `absent`, copies exist but none collectable is `blocked`, some-but-not-all is `partial`, and every copy collectable is `full`. A copy with one known source and one missing branch still counts as a copy of the known source, so it can turn a complete byte partial; the missing branch alone never proves a specific source byte has a copy.

All shape, reference, range and limit errors raise `ValueError` for the whole batch (no partial results); the object stays usable for a later valid call. Provenance is kept as deduplicated bitsets and copy counts as bit-plane counters, so the plan never expands the full source lineage: constructing and planning the 8,192-origin / 8,192-copy scale fixture stays well under 64 MiB of peak RSS growth and 8 seconds.

### Minimal runnable example

```python
from symbols import Region, RewriteCapture

# build-a and build-b share one original range; a later rewrite folds it
# again through two paths (they deduplicate); another copy is build-a only.
capture = RewriteCapture(
    regions=[Region(0x400000, 0x402000, 0, 'build-map')],
    origins=[('build-a', 0x100, 4), ('build-b', 0x200, 4)],
    rewrites=[(4, (0, 1)), (4, (2,)), (4, (3, 0)), (4, (0,))],
    installed=[(0x400000, 4), (0x401000, 5), (0x401004, 5)])

print(capture.attribute([0x400000]))   # one shared PC, two sources
# (('ambiguous', (('build-a', 256), ('build-b', 512))),)

# Subscribing only build-a cannot collect the shared block (it also carries
# build-b bytes), so only the exclusive copy is enabled and build-a's
# shared bytes stay blocked for this subscription.
print(capture.plan([('a-only', 4, [(0, 0, 4)])]))
# (('a-only', 'ready', ((0x401000, 0x401008),), 1, ((0, 4, 0, 0),)),)

# Subscribing all of build-a plus the first half of build-b collects the
# shared block's first two bytes and the whole exclusive copy; build-a is
# half full / half partial, build-b's half is full.
print(capture.plan([('both', 4, [(0, 0, 4), (1, 0, 2)])]))
# (('both', 'ready', ((0x400000, 0x400002), (0x401000, 0x401008)), 2,
#   ((2, 2, 0, 0), (2, 0, 0, 0))),)
```

The caller uses `ranges` only when `status == 'ready'`: configure them as the collector's virtual-address filter. When `status == 'slot-limit'`, compare `needed_slots` with `slots` to size the collector or narrow the subscription; the empty `ranges` must never be installed. `coverage` explains gaps: `blocked` means copies exist but their evidence (or this subscription's bytes) blocks them, and `absent` means no loaded copy exists at all, so a missed hot spot is not merely a sampling gap.

Typical full run:

```python
capture = RewriteCapture(regions, origins, rewrites, installed)
for row in capture.plan(subscriptions):
    if row[1] == 'ready':
        print(row[0], row[2])     # install these ranges
    else:
        print(row[0], 'needs', row[3], 'slots')
    print('coverage', row[4])      # full/partial/blocked/absent per want
```

The acceptance walkthrough (shared PC sources, both subscriptions' ranges and coverage, the missing-parent plan before and after repair, and the scale fixture's filter counts with time and peak RSS) is `python3 -B rewrite_demo.py`; the runnable test suite is `python3 -B -m unittest test_rewrite`.

## Incremental symbol archives for an isolated duty station

An isolated duty station can only pull data from the publisher in catalog-sized scopes. Re-packing an archive moves range boundaries whenever a symbol is prepended or addresses shift, even though most name records are unchanged. `build_symbol_delta` reuses the records already installed at the receiver so only genuinely new records cross the wire, and `SymbolDeltaStore` installs them resumably behind immutable snapshots.

The reuse unit is one **complete name record**: the two-byte little-endian length prefix plus the UTF-8 name. Two records are the same when their full length and SHA-256 match; their addresses, catalog line numbers and archive range positions may all differ.

### Publishing a delta

`build_symbol_delta(base, target, destination) -> dict` takes two `(build, catalog, read_at)` editions from `pack_export` (two issuances of the same build) and a local `destination` file for the new records.

* It walks the target catalog in range order and record order. A record present in the base edition becomes a `('copy', length, source_range, source_record)` reference; when a record occurs at several base positions the smallest `(range, record)` pair wins. Records absent from the base are written to `destination` once, in first-appearance order, even when repeated in the target — so a whole target range that no longer aligns byte-for-byte still costs nothing for the records it shares.
* Each catalog-declared range of each edition is read **at most once**; range continuity, range digests, build identity and full record formatting are all verified (including base ranges that end up unreferenced). On failure the existing `destination` bytes are untouched and the temporary output is removed.
* The returned manifest has `base`/`target` (lower-case SHA-256 hex of the raw catalog bytes), `ranges` (one tuple of descriptors per target range) and `literals` (rows of `(offset, length, digest)` into the record file). Indexes are zero-based and `length` includes the prefix. Empty archives and empty transfer files are valid; integer fields reject booleans; limits mirror `pack_export` (at most 65,536 target records, 8,192 target ranges and 65,536 new records).

### Installing and reading at the duty station

`SymbolDeltaStore(path)` owns a dedicated directory that persists across instances and processes.

* `bootstrap(build, catalog, read_at)` validates and installs the first edition, returning the catalog SHA-256. A second bootstrap on an initialized store raises `ValueError`; a failed bootstrap leaves no openable partial version and can be retried.
* `apply(build, catalog, delta, fetch)` installs a new edition and returns the target catalog SHA-256. `catalog` is the independently delivered, trusted target catalog; `delta` is the publisher's manifest (the JSON round-trip list form is accepted too); `fetch(offset, count)` reads the literal record file with the same exact-length/`OSError` contract as `read_at`. Manifest structure, counts, target-catalog binding, current-base binding, copy references and per-range length totals are all checked **before** `fetch` is ever called, so a manifest built against another catalog — even one with the same build name — is rejected without a transfer. Copy records come from the local base; every assembled target range is then re-verified by digest and record format, and only a fully verified edition becomes active.
* Each new literal is verified (length, format, digest) and durably placed before the next one is requested. If the process dies, reopening and re-applying the **same** manifest resumes and asks only for records not yet verified; a different valid manifest discards the unfinished intermediate data and starts fresh — identical record offsets never count as the same manifest. Short reads, wrong result types, bad digests or an uncomposable target raise `SymbolDeltaIntegrityError` (a `ValueError` subclass); plain argument/binding errors raise `ValueError`; underlying `OSError` values propagate unchanged. A failed or killed install never lets a new reader observe a half edition, and previously valid snapshots keep reading correctly.
* `snapshot()` is a context manager yielding `(build, catalog, read_at)` that composes directly into `PackedSymbolLookup({build: (catalog, read_at)})`; `read_at` serves exactly the catalog's complete ranges. A snapshot pins one immutable edition: it keeps reading its own bytes across later installs, while a newly opened snapshot sees only the new edition. At most eight snapshots may be open at once; entering without an active version raises `ValueError`. An install may proceed while snapshots of the **currently active** edition are open, but while a snapshot pins an already superseded edition the next install is refused with `RuntimeError` before any `fetch`; when that last old snapshot exits, the next install is allowed and the superseded body storage is released. Process exit simply ends that process's snapshots.
* Disk use stays bounded: with an install in flight or an old snapshot open, the sum of logical file lengths (each inode counted once, including hard links, temp files and logs) is at most `B_old + B_new + 4 MiB + 24·(N_old + N_new)`; with a single active version and no pending transfer it is at most `B + 4 MiB + 24·N`. Two editions with different catalogs but identical records still satisfy the bounds. The publisher-side build streams one 16 KiB range at a time, so two ~30 MiB editions add under 48 MiB of peak RSS.

### Minimal runnable example: interrupt, resume, then close the old snapshot

```python
import json
import tempfile
from pathlib import Path

from symbols import (PackedSymbolLookup, Region, SymbolDeltaStore,
                     build_symbol_delta, pack_export)

build = 'build-demo'
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)

    def pack(label, rows):
        source = root / (label + '.json')
        source.write_text(json.dumps({'build': build, 'symbols': rows}))
        body = root / (label + '.body')
        catalog = pack_export(build, source, body)
        return catalog, body.read_bytes()

    base_catalog, base_payload = pack('base', [
        [i * 0x1000, i * 0x1000 + 0x800, 'fn_%04d_base' % i]
        for i in range(12)])
    # A new leading symbol and one renamed symbol; the rest are unchanged.
    target_catalog, target_payload = pack('target', [
        [0x1000, 0x1800, 'fn_lead'],
    ] + [[(i + 2) * 0x1000, (i + 2) * 0x1000 + 0x800,
          ('fn_repl' if i == 4 else 'fn_%04d_base' % i)]
         for i in range(12)])

    records = root / 'new-records.bin'
    delta = build_symbol_delta(
        (build, base_catalog, lambda o, c: base_payload[o:o + c]),
        (build, target_catalog, lambda o, c: target_payload[o:o + c]),
        records)
    literal_file = records.read_bytes()

    store = SymbolDeltaStore(root / 'station')
    (root / 'station').mkdir()
    store.bootstrap(build, base_catalog,
                    lambda o, c: base_payload[o:o + c])

    # First transfer attempt loses the connection partway through.
    calls = []

    def flaky_fetch(offset, count):
        calls.append((offset, count))
        if len(calls) == 2:
            raise OSError('connection reset by peer')
        return literal_file[offset:offset + count]

    try:
        store.apply(build, target_catalog, delta, flaky_fetch)
    except OSError:
        pass  # the active base edition stays fully readable

    # Re-apply the SAME manifest: already-saved records are not requested
    # again, so only the still-missing literal is fetched this time.
    calls.clear()
    store.apply(build, target_catalog, delta,
                lambda o, c: literal_file[o:o + c])
    print('resume fetched:', calls)

    # Hold an old snapshot open across the next install; both generations
    # resolve the same PC according to their own catalog and body.
    with store.snapshot() as (build_id, old_catalog, old_read):
        with store.snapshot() as (_, new_catalog, new_read):
            new_lookup = PackedSymbolLookup({build_id: (new_catalog, new_read)})
            region = Region(0, 0x100000, 0, build_id)
            frame = new_lookup.resolve(
                [region], [(6 * 0x1000 + 2, True)], max_bytes=192 << 10)[0]
            print(frame.symbol, '+', frame.displacement)
    # After this block the old snapshot is closed; reopening the store
    # releases the superseded edition's body storage on the next install.
```

The full walkthrough (publisher ledger, a simulated mid-transfer `OSError`, an integrity rejection of corrupt pending bytes, resume request accounting, and two snapshots resolving one PC to different names) is `python3 -B delta_demo.py`; the runnable suites are `python3 -B -m unittest test_delta` and the 60,000-symbol RSS/disk scale gate `python3 -B -m unittest test_delta_scale`.

## Run locally

Requires Python 3.9+ and the standard library. The demo writes synthetic exports to a temporary directory and includes a wrong-build export.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
.venv/bin/python -B protected_demo.py
.venv/bin/python -B diagnose_demo.py
.venv/bin/python -B bench_diagnose.py
.venv/bin/python -B unwind_demo.py
.venv/bin/python -B rewrite_demo.py
.venv/bin/python -B delta_demo.py
.venv/bin/python -B -m unittest test_delta
.venv/bin/python -B -m unittest test_delta_scale
```

Expected demonstration output:

```text
decode+5; symbol gap; build-b symbols unavailable; unmapped
```
