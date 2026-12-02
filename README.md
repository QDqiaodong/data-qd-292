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

## Run locally

Requires Python 3.9+ and the standard library. The demo writes synthetic exports to a temporary directory and includes a wrong-build export.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
```

Expected demonstration output:

```text
decode+5; symbol gap; build-b symbols unavailable; unmapped
```
