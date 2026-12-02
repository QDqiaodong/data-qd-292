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

## Run locally

Requires Python 3.9+ and the standard library. The demo writes synthetic exports to a temporary directory and includes a wrong-build export.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
.venv/bin/python -B diagnose_demo.py
.venv/bin/python -B bench_diagnose.py
```

Expected demonstration output:

```text
decode+5; symbol gap; build-b symbols unavailable; unmapped
```
