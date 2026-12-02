# Build-aware crash symbol lookup

`SymbolLookup.resolve(regions, addresses)` takes a captured process map and a sequence of instruction addresses. It finds each mapped region, translates the address by that region's image offset, and queries a local JSON symbol export for the exact build ID. It returns frames in input order with a status and attribution. Unmapped addresses, gaps inside a known build and missing or invalid exports have distinct statuses.

Regions and symbols use half-open, non-overlapping integer ranges. A region `(start, end, offset, build)` maps `start` to `offset`. Exports contain `{"build":"build-a","symbols":[[64,80,"decode"]]}`. Lookups read each referenced export at most once per capture. The API consumes externally captured mappings and pre-extracted symbols. It has no native binary parser, process capture agent or symbol fetching service.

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
