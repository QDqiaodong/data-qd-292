"""Resolve crash frames against exact captured mappings and symbol exports.

``SymbolLookup`` reads a local JSON export for every referenced build.  For
incident response, ``pack_export`` turns a JSON export into a compact archive
whose *body* is split into a small number of verified byte ranges.  The
returned catalog lets a responder pre-compute exactly which body ranges a
batch of instruction addresses will need (``PackedSymbolLookup.dependencies``)
and then resolve the batch inside a byte quota (``PackedSymbolLookup.resolve``).

``protect_archive`` stores one such build across three independently
offline-able volume files plus a separate binary layout carrying per-range
recovery paths; ``ProtectedSymbolLookup`` validates that binding and resolves
a batch against per-volume readers and byte quotas while maximizing delivered
frames under the any-one-volume-offline guarantee.

``diagnose_capture`` attributes one same-process capture batch whose mapping
records and sampled frames were collected by different collectors.  Clock
domains carry one shared integer offset chosen from a closed range; mapping
evidence is spacetime boxes with half-open time/address intervals plus
explicit unmapped markers.  It returns per-frame candidate locations and
unknown/unmapped flags, maximal merge groups, and three-valued pair
diagnostics (``same`` / ``different`` with the earliest offset witness /
``insufficient``).  It uses no symbol names and does not touch the legacy
lookup entry points.

``unwind_capture`` reconstructs the provable call chain of every crashed
thread in one immutable incident snapshot.  The duty side supplies register
state, exact-build mappings and a small set of unwind rules; stack pages
arrive from an offline collector as a one-shot stream that may have gaps.
Each thread is unwound only as far as the captured pages prove, and the
companion recapture plan names the whole pages that would unlock the next
recovery point, gated by a post-incident capture policy that may be
narrower than the original collection.  Pages stream through a temporary
file so a full 16,384-page capture never resides in memory.

``RewriteCapture`` fixes one process address map plus linker provenance:
logical ``origins``, block ``rewrites`` that may lose a branch, and
``installed`` loaded copies.  ``attribute`` reports every evidenced
``(build, image_offset)`` for a PC, deduplicating rewrite paths; ``plan``
translates subscriptions into merged virtual filter ranges, refusing to
publish when the necessary slots exceed the budget and reporting per-want
coverage before that limit.
"""
import bisect
import hashlib
import heapq
import itertools
import json
import os
import re
import shutil
import struct
import tempfile
import threading
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

_MAGIC = b'SYMBARC1'
_VERSION = 1
_MAX_BUILD_LEN = 64
_MAX_SYMBOLS = 65_536
_MAX_NAME_BYTES = 512
_MAX_SPAN = 1 << 32
_MAX_EXPORT_BYTES = 256 << 20
_MAX_CATALOG_BYTES = 1 << 20
_MAX_RANGES = 8_192
_MAX_RANGE_BYTES = 16_384
_MAX_PER_ADDRESS_RANGES = 3
_MAX_PER_ADDRESS_BYTES = 24 << 10
_MAX_REGISTRY_BUILDS = 4
_MAX_REGIONS = 2_048
_MAX_REQUESTS = 12
_MAX_MAX_BYTES = 192 << 10
_MAX_U64 = (1 << 64) - 1
_HEADROOM = 2 << 20

_PROTECT_MAGIC = b'SYMPROT1'
_PROTECT_VERSION = 1
_MAX_LAYOUT_BYTES = 2 << 20
_PROTECT_VOLUMES = 3
_PROTECT_MAX_PATHS = 3
_PROTECT_MAX_PATH_FRAGS = 2
_PROTECT_HEADER = struct.Struct('>8sHH32sII')   # magic, version, build len,
                                                # catalog sha256, n_ranges,
                                                # n_fragments
_PROTECT_VOLUME_LEN = struct.Struct('>Q')
_PROTECT_FRAGMENT = struct.Struct('>BQH32s')     # volume, offset, count, digest
_PROTECT_U8 = struct.Struct('>B')
_PROTECT_U16 = struct.Struct('>H')

_BUILD_RE = re.compile('[A-Za-z0-9_-]+')
_CATALOG_HEADER = struct.Struct('>8sIHHII')          # magic, version, build len,
                                                     # _, n_ranges, n_symbols
_RANGE_STRUCT = struct.Struct('>II32sIH')            # body offset, length,
                                                     # digest, first symbol, count
_SYMBOL_STRUCT = struct.Struct('>II')                # start, end - 1


# --------------------------------------------------------------------------
# Legacy JSON lookup (public behaviour unchanged)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Region:
    start: int
    end: int
    offset: int
    build: str


@dataclass(frozen=True)
class Frame:
    pc: int
    status: str
    build: str = ''
    symbol: str = ''
    displacement: int = 0


class SymbolLookup:
    def __init__(self, registry):
        self._files = {build: Path(path) for build, path in registry.items()}

    def _table(self, build):
        path = self._files[build]
        doc = json.loads(path.read_text(encoding='utf-8'))
        if doc['build'] != build:
            raise ValueError('symbol export has the wrong build identity')
        rows = tuple(sorted(tuple(row) for row in doc['symbols']))
        previous = 0
        for start, end, name in rows:
            if (type(start) is not int or type(end) is not int or not previous <= start < end
                    or not isinstance(name, str) or not name):
                raise ValueError('invalid symbol extent')
            previous = end
        return [r[0] for r in rows], rows

    def resolve(self, regions, addresses):
        regions = tuple(sorted(regions, key=lambda region: region.start))
        previous = 0
        for region in regions:
            if not (previous <= region.start < region.end and region.offset >= 0 and region.build):
                raise ValueError('invalid mapped region')
            previous = region.end
        starts = [region.start for region in regions]
        exports = {}
        result = []
        for pc in addresses:
            index = bisect.bisect_right(starts, pc) - 1
            if index < 0 or pc >= regions[index].end:
                result.append(Frame(pc, 'unmapped'))
                continue
            region = regions[index]
            if region.build not in exports:
                try:
                    exports[region.build] = self._table(region.build)
                except (OSError, ValueError, KeyError, TypeError):
                    exports[region.build] = None
            table = exports[region.build]
            if table is None:
                result.append(Frame(pc, 'symbols unavailable', region.build))
                continue
            offset = region.offset + pc - region.start
            starts_for_build, rows = table
            index = bisect.bisect_right(starts_for_build, offset) - 1
            if index < 0 or offset >= rows[index][1]:
                result.append(Frame(pc, 'symbol gap', region.build))
                continue
            start, _, name = rows[index]
            result.append(Frame(pc, 'resolved', region.build, name, offset - start))
        return tuple(result)


# --------------------------------------------------------------------------
# Validation helpers
# --------------------------------------------------------------------------

def _is_int(value):
    return type(value) is int


def _valid_build(build):
    return (isinstance(build, str) and 1 <= len(build) <= _MAX_BUILD_LEN
            and _BUILD_RE.fullmatch(build) is not None)


def _require_build(build):
    if not _valid_build(build):
        raise ValueError('invalid build identity')
    return build


def _require_u64(value, what):
    if not _is_int(value) or not 0 <= value <= _MAX_U64:
        raise ValueError('invalid ' + what)
    return value


# --------------------------------------------------------------------------
# Packing
#
# The archive body is a concatenation of verified ranges.  Every range holds a
# run of consecutive (start-ordered) symbols, each as ``<u16 length><name>``.
# The catalog carries the build identity, the symbol intervals, and one
# descriptor per range (body offset, length, SHA-256 digest, first symbol, and
# record count).  Names never appear in the catalog.  A gap is therefore proved
# by the catalog alone; a name costs exactly one verified range read.
# --------------------------------------------------------------------------

def _read_export(source):
    path = Path(source)
    size = path.stat().st_size
    if size > _MAX_EXPORT_BYTES:
        raise ValueError('symbol export exceeds 256 MiB')
    with path.open('rb') as stream:
        raw = stream.read(_MAX_EXPORT_BYTES + 1)
    if len(raw) > _MAX_EXPORT_BYTES:
        raise ValueError('symbol export exceeds 256 MiB')
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ValueError('symbol export is not valid JSON') from exc
    if not isinstance(doc, dict):
        raise ValueError('symbol export is not an object')
    if 'build' not in doc or doc['build'] is None:
        raise ValueError('invalid build identity')
    rows = doc.get('symbols')
    if not isinstance(rows, (list, tuple)):
        raise ValueError('invalid symbol list')
    if len(rows) > _MAX_SYMBOLS:
        raise ValueError('too many symbols')
    symbols = []
    for row in rows:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            raise ValueError('invalid symbol extent')
        start, end, name = row
        if not _is_int(start) or not _is_int(end) or not 0 <= start < end <= _MAX_SPAN:
            raise ValueError('invalid symbol extent')
        if not isinstance(name, str) or not name:
            raise ValueError('invalid symbol name')
        try:
            encoded = name.encode('utf-8')
        except UnicodeEncodeError as exc:
            raise ValueError('invalid symbol name') from exc
        if len(encoded) > _MAX_NAME_BYTES:
            raise ValueError('symbol name exceeds 512 bytes')
        symbols.append((start, end, encoded))
    # Rows may arrive out of order; only overlap is forbidden.
    symbols.sort(key=lambda row: (row[0], row[1]))
    for previous_row, row in zip(symbols, symbols[1:]):
        if row[0] < previous_row[1]:
            raise ValueError('overlapping symbol extents')
    return doc['build'], symbols


def _partition(symbols):
    """Split start-ordered symbols into consecutive 1..16384 byte runs."""
    chunks = []
    current = []
    length = 0
    for start, end, encoded in symbols:
        record = 2 + len(encoded)
        if current and length + record > _MAX_RANGE_BYTES:
            chunks.append(current)
            current = []
            length = 0
        current.append((start, end, encoded))
        length += record
    if current:
        chunks.append(current)
    return chunks


def _build_body_and_catalog(build, symbols):
    chunks = _partition(symbols)
    if len(chunks) > _MAX_RANGES:
        raise ValueError('too many archive ranges')
    descriptors = []
    body = bytearray()
    first_symbol = 0
    for chunk in chunks:
        payload = bytearray()
        for start, end, encoded in chunk:
            payload += struct.pack('<H', len(encoded))
            payload += encoded
        payload = bytes(payload)
        if not 1 <= len(payload) <= _MAX_RANGE_BYTES:
            raise ValueError('invalid archive range size')
        descriptors.append(_RANGE_STRUCT.pack(len(body), len(payload),
                                              hashlib.sha256(payload).digest(),
                                              first_symbol, len(chunk)))
        body += payload
        first_symbol += len(chunk)

    header = _CATALOG_HEADER.pack(_MAGIC, _VERSION, len(build), 0,
                                  len(descriptors), len(symbols))
    catalog = bytearray(header)
    catalog += build.encode('ascii')
    for descriptor in descriptors:
        catalog += descriptor
    for start, end, _encoded in symbols:
        catalog += _SYMBOL_STRUCT.pack(start, end - 1)
    catalog = bytes(catalog)

    if len(catalog) > _MAX_CATALOG_BYTES:
        raise ValueError('catalog exceeds 1 MiB')
    names_total = sum(len(encoded) for _, _, encoded in symbols)
    if len(body) > names_total + _HEADROOM:
        raise ValueError('archive body exceeds its size budget')
    return bytes(body), catalog


def pack_export(build, source, destination):
    """Pack a local JSON symbol export into a catalog and verified body.

    ``build`` must exactly match the export's build identity.  ``source`` is
    the local JSON export, ``destination`` the local body path (same parent
    directory must exist).  Returns the catalog bytes; the caller saves the
    catalog separately.  On failure the destination's existing bytes are
    untouched.
    """
    _require_build(build)
    source_path = Path(source)
    destination_path = Path(destination)
    if source_path == destination_path:
        raise ValueError('source and destination must differ')

    export_build, symbols = _read_export(source_path)
    if export_build != build:
        raise ValueError('symbol export has the wrong build identity')

    body, catalog = _build_body_and_catalog(build, symbols)

    parent = destination_path.parent
    handle, temporary = tempfile.mkstemp(prefix='.symbols-', suffix='.tmp',
                                         dir=str(parent))
    try:
        with os.fdopen(handle, 'wb') as stream:
            stream.write(body)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, str(destination_path))
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return catalog


# --------------------------------------------------------------------------
# Catalog parsing
# --------------------------------------------------------------------------

class _Catalog:
    __slots__ = ('build', 'starts', 'ends', 'first', 'counts', 'offsets',
                 'lengths', 'digests')

    def __init__(self, build, starts, ends, first, counts, offsets, lengths,
                 digests):
        self.build = build
        self.starts = starts
        self.ends = ends
        self.first = first
        self.counts = counts
        self.offsets = offsets
        self.lengths = lengths
        self.digests = digests

    def locate(self, image_offset):
        """Return ``(range_index, record_index, symbol_start)`` or ``None``."""
        index = bisect.bisect_right(self.starts, image_offset) - 1
        if index < 0 or image_offset >= self.ends[index]:
            return None
        holder = bisect.bisect_right(self.first, index) - 1
        if holder < 0 or index >= self.first[holder] + self.counts[holder]:
            return None
        return holder, index - self.first[holder], self.starts[index]


def _parse_catalog(data, build):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError('invalid symbol catalog')
    data = bytes(data)
    if len(data) > _MAX_CATALOG_BYTES:
        return None
    try:
        magic, version, build_len, _reserved, n_ranges, n_symbols = \
            _CATALOG_HEADER.unpack_from(data)
    except struct.error:
        return None
    if magic != _MAGIC or version != _VERSION:
        return None
    if build_len > _MAX_BUILD_LEN or n_ranges > _MAX_RANGES \
            or n_symbols > _MAX_SYMBOLS:
        return None
    position = _CATALOG_HEADER.size
    if position + build_len > len(data):
        return None
    try:
        stored_build = data[position:position + build_len].decode('ascii')
    except UnicodeDecodeError:
        return None
    if stored_build != build:
        return None
    position += build_len

    if n_symbols == 0:
        if n_ranges != 0:
            return None
        if position != len(data):
            return None
        return _Catalog(build, [], [], [], [], [], [], [])

    first, counts, offsets, lengths, digests = [], [], [], [], []
    expected_first = 0
    try:
        for _ in range(n_ranges):
            body_offset, length, digest, first_symbol, count = \
                _RANGE_STRUCT.unpack_from(data, position)
            position += _RANGE_STRUCT.size
            if not 1 <= length <= _MAX_RANGE_BYTES:
                return None
            if first_symbol != expected_first or count < 1:
                return None
            if first_symbol + count > n_symbols:
                return None
            first.append(first_symbol)
            counts.append(count)
            offsets.append(body_offset)
            lengths.append(length)
            digests.append(digest)
            expected_first += count
    except struct.error:
        return None
    if expected_first != n_symbols:
        return None

    starts, ends = [], []
    previous_end = 0
    try:
        for _ in range(n_symbols):
            start, last = _SYMBOL_STRUCT.unpack_from(data, position)
            position += _SYMBOL_STRUCT.size
            end = last + 1
            if not 0 <= start < end <= _MAX_SPAN:
                return None
            if start < previous_end:
                return None
            starts.append(start)
            ends.append(end)
            previous_end = end
    except struct.error:
        return None
    if position != len(data):
        return None
    return _Catalog(build, starts, ends, first, counts, offsets, lengths,
                    digests)


# --------------------------------------------------------------------------
# Packed lookup
# --------------------------------------------------------------------------

class PackedSymbolLookup:
    def __init__(self, registry):
        if not isinstance(registry, dict) or len(registry) > _MAX_REGISTRY_BUILDS:
            raise ValueError('invalid symbol registry')
        self._readers = {}
        self._catalogs = {}
        for build, entry in registry.items():
            _require_build(build)
            if not isinstance(entry, (tuple, list)) or len(entry) != 2:
                raise ValueError('invalid symbol registry entry')
            directory, read_at = entry
            if not isinstance(directory, (bytes, bytearray, memoryview)):
                raise ValueError('invalid symbol catalog')
            if not callable(read_at):
                raise ValueError('invalid symbol reader')
            self._readers[build] = read_at
            self._catalogs[build] = _parse_catalog(directory, build)

    def dependencies(self, build, image_offset):
        _require_build(build)
        if not _is_int(image_offset) or image_offset < 0:
            raise ValueError('invalid image offset')
        catalog = self._catalogs.get(build)
        if catalog is None:
            return None
        if image_offset >= _MAX_SPAN:
            return ()
        located = catalog.locate(image_offset)
        if located is None:
            return ()
        holder, record, _start = located
        count = catalog.lengths[holder]
        return ((catalog.offsets[holder], count),)

    def resolve(self, regions, requests, *, max_bytes):
        mapped = self._validate_regions(regions)
        asks = self._validate_requests(requests)
        if not _is_int(max_bytes) or not 0 <= max_bytes <= _MAX_MAX_BYTES:
            raise ValueError('invalid byte budget')

        starts = [region['start'] for region in mapped]
        frames = []
        candidates = []
        for position, (pc, critical) in enumerate(asks):
            index = bisect.bisect_right(starts, pc) - 1
            if index < 0 or pc >= mapped[index]['end']:
                frames.append(('unmapped', '', 0))
                continue
            region = mapped[index]
            build = region['build']
            image_offset = region['offset'] + pc - region['start']
            catalog = self._catalogs.get(build)
            if catalog is None:
                frames.append(('symbols unavailable', build, 0))
                continue
            if image_offset >= _MAX_SPAN:
                frames.append(('symbol gap', build, 0))
                continue
            located = catalog.locate(image_offset)
            if located is None:
                frames.append(('symbol gap', build, 0))
                continue
            holder, record, symbol_start = located
            key = (build, catalog.offsets[holder], catalog.lengths[holder])
            candidate = {
                'position': position,
                'critical': critical,
                'build': build,
                'image_offset': image_offset,
                'symbol_start': symbol_start,
                'holder': holder,
                'record': record,
                'key': key,
            }
            frames.append(('candidate', build, candidate))
            candidates.append(candidate)

        selected = self._select(candidates, max_bytes)
        results = [None] * len(asks)
        for position, frame in enumerate(frames):
            if frame[0] != 'candidate':
                status, build, _ = frame
                results[position] = Frame(asks[position][0], status, build)
        chosen = [candidate for candidate in candidates
                  if candidate['position'] in selected]
        # Read the chosen union once per (build, offset, count), before any
        # decision is made about individual frames.
        payloads = {}
        for candidate in chosen:
            key = candidate['key']
            if key not in payloads:
                payloads[key] = self._read(key, candidate['holder'])
        for candidate in candidates:
            position = candidate['position']
            pc = asks[position][0]
            if position not in selected:
                results[position] = Frame(pc, 'over budget', candidate['build'])
                continue
            payload = payloads[candidate['key']]
            if payload is None:
                results[position] = Frame(pc, 'symbols unavailable',
                                          candidate['build'])
                continue
            name = _record_name(payload, candidate['record'])
            if name is None:
                results[position] = Frame(pc, 'symbols unavailable',
                                          candidate['build'])
                continue
            displacement = candidate['image_offset'] - candidate['symbol_start']
            results[position] = Frame(pc, 'resolved', candidate['build'], name,
                                      displacement)
        return tuple(results)

    def _read(self, key, holder):
        build, offset, count = key
        reader = self._readers[build]
        try:
            data = reader(offset, count)
        except Exception:
            return None
        if not isinstance(data, (bytes, bytearray)) or len(data) != count:
            return None
        if hashlib.sha256(bytes(data)).digest() != self._catalogs[build].digests[holder]:
            return None
        return bytes(data)

    @staticmethod
    def _select(candidates, max_bytes):
        if not candidates:
            return frozenset()
        best = None
        best_key = None
        total = len(candidates)
        for mask in range(1 << total):
            union = set()
            chosen = 0
            critical = 0
            cost = 0
            bits = []
            for index, candidate in enumerate(candidates):
                picked = (mask >> index) & 1
                bits.append(picked)
                if not picked:
                    continue
                chosen += 1
                if candidate['critical']:
                    critical += 1
                if candidate['key'] not in union:
                    union.add(candidate['key'])
                    cost += candidate['key'][2]
            if cost > max_bytes:
                continue
            key = (critical, chosen, tuple(bits))
            if best_key is None or key > best_key:
                best_key = key
                best = mask
        if best is None:
            return frozenset()
        return frozenset(candidate['position']
                         for index, candidate in enumerate(candidates)
                         if (best >> index) & 1)

    @staticmethod
    def _validate_regions(regions):
        try:
            rows = tuple(regions)
        except TypeError as exc:
            raise ValueError('invalid mapped regions') from exc
        if len(rows) > _MAX_REGIONS:
            raise ValueError('too many mapped regions')
        mapped = []
        for region in rows:
            try:
                start = region.start
                end = region.end
                offset = region.offset
                build = region.build
            except AttributeError as exc:
                raise ValueError('invalid mapped region') from exc
            _require_u64(start, 'region start')
            _require_u64(end, 'region end')
            _require_u64(offset, 'region offset')
            _require_build(build)
            if not start < end:
                raise ValueError('invalid mapped region')
            mapped.append({'start': start, 'end': end, 'offset': offset,
                           'build': build})
        mapped.sort(key=lambda region: region['start'])
        previous = 0
        for region in mapped:
            if not previous <= region['start']:
                raise ValueError('overlapping mapped regions')
            previous = region['end']
        return mapped

    @staticmethod
    def _validate_requests(requests):
        if not isinstance(requests, (tuple, list)) or not 1 <= len(requests) <= _MAX_REQUESTS:
            raise ValueError('invalid requests')
        asks = []
        for request in requests:
            if not isinstance(request, (tuple, list)) or len(request) != 2:
                raise ValueError('invalid request')
            pc, critical = request
            _require_u64(pc, 'program counter')
            if not isinstance(critical, bool):
                raise ValueError('invalid critical flag')
            asks.append((pc, critical))
        return asks


def _record_name(payload, record):
    position = 0
    for index in range(record + 1):
        if position + 2 > len(payload):
            return None
        length = struct.unpack_from('<H', payload, position)[0]
        position += 2
        if position + length > len(payload):
            return None
        if index == record:
            try:
                name = payload[position:position + length].decode('utf-8')
            except UnicodeDecodeError:
                return None
            if not name:
                return None
            return name
        position += length
    return None


# --------------------------------------------------------------------------
# Three-volume protected archive
#
# ``protect_archive`` turns one ``pack_export`` build (catalog plus its body)
# into three independently offline-able volume files and a small binary
# *layout* returned to the caller.  Each logical range is stored with a
# rotated two-half gadget: a cut P|S of the range is kept as one fragment on
# a "prefix home" volume and one on a "suffix home" volume, while a third
# "double home" volume keeps copies of both halves.  The three pair paths
# (homes (a,b), (a,d), (d,b)) therefore let the range be reconstructed from
# any two surviving volumes.  Per range the three volume loads are a
# permutation of ``(len, ceil(len/2), floor(len/2))``; a deterministic
# descending-length greedy balances the three files inside the mandated
# ``ceil(2*(N+L)/3)`` per-file cap while total fragment bytes stay at ``2N``.
# Length-1 ranges use two replicated single-byte fragments and two paths.
# The layout records declared volume lengths, every physical fragment's
# SHA-256, and the 1-3 paths of each logical range.  ``ProtectedSymbolLookup``
# only parses the catalog and layout; readers are supplied per resolve batch.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class _ProtectedLayout:
    volume_lengths: tuple
    fragments: tuple          # ((volume, offset, count, digest), ...)
    range_routes: tuple       # per range: tuple of paths; path = ((v,o,c), ...)
    range_path_fids: tuple   # per range: tuple of paths; path = (fid, ...)


def _protect_contributions(length):
    """Per-volume fragment bytes one range adds to the three files."""
    if length == 1:
        return (1, 1, 0)
    prefix = length // 2
    suffix = length - prefix
    return (length, suffix, prefix)


def _protect_place(lengths):
    """Choose a volume-load permutation per range.

    Ranges are scheduled longest-first; each range's three contribution
    values are paired descending with the currently least-loaded volumes.
    Returns ``perm_by_range[h][volume] = bytes placed on that volume`` and
    the resulting total loads.
    """
    count = len(lengths)
    loads = [0, 0, 0]
    perm_by_range = [None] * count
    order = sorted(range(count), key=lambda h: (-lengths[h], h))
    for holder in order:
        values = sorted(_protect_contributions(lengths[holder]), reverse=True)
        volume_order = sorted(range(_PROTECT_VOLUMES),
                              key=lambda volume: (loads[volume], volume))
        permutation = [0, 0, 0]
        for value, volume in zip(values, volume_order):
            permutation[volume] = value
            loads[volume] += value
        perm_by_range[holder] = permutation
    return perm_by_range, tuple(loads)


def _protect_repair(lengths, perm_by_range, loads, cap):
    """Coordinate-descent safety net if the greedy ever misses the cap.

    Mutates ``perm_by_range`` in place to the improved permutations and
    returns the resulting total loads.
    """
    current = [tuple(perm) for perm in perm_by_range]
    loads = list(loads)
    for _pass in range(64):
        if max(loads) <= cap:
            for holder, perm in enumerate(current):
                perm_by_range[holder] = list(perm)
            return tuple(loads)
        improved = False
        for holder, length in enumerate(lengths):
            candidates = set(itertools.permutations(
                _protect_contributions(length)))
            best_perm = current[holder]
            best_key = (max(loads), tuple(sorted(loads)))
            for perm in candidates:
                new_loads = [loads[v] - current[holder][v] + perm[v]
                            for v in range(_PROTECT_VOLUMES)]
                key = (max(new_loads), tuple(sorted(new_loads)))
                if key < best_key:
                    best_key = key
                    best_perm = perm
            if best_perm != current[holder]:
                for v in range(_PROTECT_VOLUMES):
                    loads[v] += best_perm[v] - current[holder][v]
                current[holder] = best_perm
                improved = True
        if not improved:
            break
    for holder, perm in enumerate(current):
        perm_by_range[holder] = list(perm)
    return tuple(loads)


def _build_protected_layout(build, catalog_bytes, catalog, body):
    """Validate the source body and construct layout bytes + volume bytes."""
    lengths = catalog.lengths
    body_length = len(body)

    # The pack_export body is the exact concatenation of the catalog ranges;
    # this verifies source length, tiling and every per-range digest.
    cursor = 0
    for holder, (offset, length, digest) in enumerate(
            zip(catalog.offsets, lengths, catalog.digests)):
        if offset != cursor:
            raise ValueError('catalog ranges are not contiguous in the body')
        if not 1 <= length <= _MAX_RANGE_BYTES:
            raise ValueError('invalid logical range length')
        if cursor + length > body_length:
            raise ValueError('source body is shorter than its catalog ranges')
        chunk = body[cursor:cursor + length]
        if hashlib.sha256(chunk).digest() != digest:
            raise ValueError('logical range digest mismatch in source body')
        cursor += length
    if cursor != body_length:
        raise ValueError('source body length does not match the catalog')

    total_n = body_length
    longest = max(lengths, default=0)
    per_file_cap = (2 * (total_n + longest) + 2) // 3

    perm_by_range, loads = _protect_place(lengths)
    if sum(loads) != 2 * total_n or max(loads) > per_file_cap:
        loads = _protect_repair(lengths, perm_by_range, loads, per_file_cap)
        if sum(loads) != 2 * total_n or max(loads) > per_file_cap:
            raise ValueError('archive cannot satisfy the volume size bounds')

    buffers = [bytearray() for _ in range(_PROTECT_VOLUMES)]
    fragments = []          # (volume, offset, count, digest)
    range_path_fids = []

    def add_fragment(volume, data):
        offset = len(buffers[volume])
        buffers[volume] += data
        fid = len(fragments)
        fragments.append((volume, offset, len(data),
                           hashlib.sha256(bytes(data)).digest()))
        return fid

    cursor = 0
    for holder, length in enumerate(lengths):
        data = body[cursor:cursor + length]
        cursor += length
        permutation = perm_by_range[holder]

        if length == 1:
            homes = sorted(v for v in range(_PROTECT_VOLUMES)
                           if permutation[v] == 1)
            if len(homes) != 2:
                raise ValueError('invalid small-range placement')
            fids = [add_fragment(home, data) for home in homes]
            # Two distinct single-fragment paths; either replica recovers
            # the byte and each survives the other's volume going offline.
            paths = ((fids[0],), (fids[1],))
            range_path_fids.append(paths)
            continue

        prefix_len = length // 2
        suffix_len = length - prefix_len
        doubled = next(v for v in range(_PROTECT_VOLUMES)
                       if permutation[v] == length)
        others = [v for v in range(_PROTECT_VOLUMES) if v != doubled]
        first, second = others
        # Map the prefix (length prefix_len) and suffix (suffix_len) homes
        # onto the volumes the balancing pass assigned those contributions.
        if permutation[first] == prefix_len and \
                permutation[second] == suffix_len:
            prefix_home, suffix_home = first, second
        elif permutation[first] == suffix_len and \
                permutation[second] == prefix_len:
            prefix_home, suffix_home = second, first
        else:
            # Equal halves: either orientation has identical load.
            prefix_home, suffix_home = first, second

        prefix = data[:prefix_len]
        suffix = data[prefix_len:]
        f_prefix_home = add_fragment(prefix_home, prefix)
        f_suffix_home = add_fragment(suffix_home, suffix)
        f_prefix_double = add_fragment(doubled, prefix)
        f_suffix_double = add_fragment(doubled, suffix)

        # Ordered so concatenating the fragments in path order yields the
        # exact logical range bytes.  The three paths cover all three
        # volume pairs, guaranteeing recovery after any single outage.
        path_ab = (f_prefix_home, f_suffix_home)
        path_ad = (f_prefix_home, f_suffix_double)
        path_db = (f_prefix_double, f_suffix_home)
        range_path_fids.append((path_ab, path_ad, path_db))

    volume_lengths = tuple(len(buffer) for buffer in buffers)
    if volume_lengths != loads:
        raise ValueError('internal volume accounting error')
    if any(size > per_file_cap for size in volume_lengths):
        raise ValueError('volume file exceeds the per-file size bound')
    if sum(volume_lengths) > 2 * total_n:
        raise ValueError('volume total exceeds the 2N size bound')

    build_bytes = build.encode('ascii')
    header = _PROTECT_HEADER.pack(
        _PROTECT_MAGIC, _PROTECT_VERSION, len(build_bytes),
        hashlib.sha256(catalog_bytes).digest(), len(lengths), len(fragments))
    layout = bytearray(header)
    layout += build_bytes
    for size in volume_lengths:
        layout += _PROTECT_VOLUME_LEN.pack(size)
    for volume, offset, count, digest in fragments:
        layout += _PROTECT_FRAGMENT.pack(volume, offset, count, digest)
    for paths in range_path_fids:
        layout += _PROTECT_U8.pack(len(paths))
        for path in paths:
            layout += _PROTECT_U8.pack(len(path))
            for fid in path:
                layout += _PROTECT_U16.pack(fid)
    layout = bytes(layout)
    if len(layout) > _MAX_LAYOUT_BYTES:
        raise ValueError('protected layout exceeds 2 MiB')
    return layout, tuple(bytes(buffer) for buffer in buffers)


def protect_archive(build, catalog, body, destination):
    """Store one pack_export build's ranges across three offline-able volumes.

    ``catalog`` is the catalog bytes returned by ``pack_export`` for this
    exact build, and ``body`` is the local body path that produced it.
    ``destination`` is a not-yet-existing directory whose parent exists; on
    success it contains ``volume-0.bin``, ``volume-1.bin`` and
    ``volume-2.bin`` and the return value is the layout bytes the caller
    saves separately (at most 2 MiB).  Invalid build/catalog/body content
    raises ``ValueError``; local I/O errors propagate as ``OSError``.  A
    pre-existing destination raises ``ValueError`` and is left untouched;
    on any failure after creating the directory it is removed together with
    this call's temporary data.  Callers must not write the same target
    concurrently.
    """
    _require_build(build)
    if not isinstance(catalog, (bytes, bytearray, memoryview)):
        raise ValueError('invalid symbol catalog')
    catalog_bytes = bytes(catalog)
    parsed_catalog = _parse_catalog(catalog_bytes, build)
    if parsed_catalog is None:
        raise ValueError('invalid symbol catalog or build mismatch')

    body_path = Path(body)
    body_bytes = body_path.read_bytes()  # local I/O errors stay OSError

    layout, volumes = _build_protected_layout(
        build, catalog_bytes, parsed_catalog, body_bytes)

    destination_path = Path(destination)
    if destination_path.exists() or destination_path.is_symlink():
        raise ValueError('protected archive destination already exists')

    try:
        destination_path.mkdir()
    except FileExistsError as exc:
        raise ValueError('protected archive destination already exists') from exc

    try:
        for volume in range(_PROTECT_VOLUMES):
            final_path = destination_path / ('volume-%d.bin' % volume)
            handle, temporary = tempfile.mkstemp(
                prefix='.volume-', suffix='.tmp', dir=str(destination_path))
            try:
                with os.fdopen(handle, 'wb') as stream:
                    stream.write(volumes[volume])
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, str(final_path))
            except BaseException:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                raise
        try:
            directory_fd = os.open(str(destination_path), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            pass
    except BaseException:
        shutil.rmtree(str(destination_path), ignore_errors=True)
        raise
    return layout


def _parse_protected_layout(raw, build, catalog_bytes, catalog):
    """Parse and fully validate a protected layout (no volume reads)."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError('invalid protected layout')
    data = bytes(raw)
    if len(data) > _MAX_LAYOUT_BYTES:
        raise ValueError('protected layout exceeds 2 MiB')

    position = 0

    def take(size, what):
        nonlocal position
        if position + size > len(data):
            raise ValueError('truncated protected layout: ' + what)
        chunk = data[position:position + size]
        position += size
        return chunk

    try:
        magic, version, build_len, catalog_digest, n_ranges, n_fragments = \
            _PROTECT_HEADER.unpack(take(_PROTECT_HEADER.size, 'header'))
    except struct.error as exc:
        raise ValueError('invalid protected layout header') from exc
    if magic != _PROTECT_MAGIC or version != _PROTECT_VERSION:
        raise ValueError('bad protected layout magic or version')
    if build_len > _MAX_BUILD_LEN or n_ranges > _MAX_RANGES \
            or n_fragments > n_ranges * 8 + 8:
        raise ValueError('protected layout header fields out of range')
    try:
        stored_build = take(build_len, 'build').decode('ascii')
    except UnicodeDecodeError as exc:
        raise ValueError('invalid protected layout build identity') from exc
    if not _valid_build(stored_build) or stored_build != build:
        raise ValueError('protected layout build mismatch')
    if catalog_digest != hashlib.sha256(catalog_bytes).digest():
        raise ValueError('protected layout is not bound to this catalog')
    if n_ranges != len(catalog.lengths):
        raise ValueError('protected layout range count does not match catalog')

    volume_lengths = []
    for _ in range(_PROTECT_VOLUMES):
        volume_lengths.append(_PROTECT_VOLUME_LEN.unpack(
            take(_PROTECT_VOLUME_LEN.size, 'volume length'))[0])

    fragments = []
    for _ in range(n_fragments):
        try:
            volume, offset, count, digest = _PROTECT_FRAGMENT.unpack(
                take(_PROTECT_FRAGMENT.size, 'fragment'))
        except struct.error as exc:
            raise ValueError('invalid protected layout fragment') from exc
        if volume not in (0, 1, 2):
            raise ValueError('fragment volume must be 0, 1 or 2')
        if not 1 <= count <= _MAX_RANGE_BYTES:
            raise ValueError('fragment length out of range')
        if offset < 0 or offset + count > volume_lengths[volume]:
            raise ValueError('fragment crosses its declared volume boundary')
        fragments.append((volume, offset, count, digest))

    range_path_fids = []
    range_routes = []
    for holder in range(n_ranges):
        n_paths = _PROTECT_U8.unpack(take(1, 'path count'))[0]
        if not 1 <= n_paths <= _PROTECT_MAX_PATHS:
            raise ValueError('each logical range needs 1..3 paths')
        paths_fids = []
        routes = []
        seen_identities = set()
        for _ in range(n_paths):
            n_frags = _PROTECT_U8.unpack(take(1, 'path fragment count'))[0]
            if not 1 <= n_frags <= _PROTECT_MAX_PATH_FRAGS:
                raise ValueError('each path needs 1..2 fragments')
            fids = []
            identities = []
            volumes_seen = set()
            total_bytes = 0
            for _ in range(n_frags):
                fid = _PROTECT_U16.unpack(take(2, 'fragment id'))[0]
                if fid >= n_fragments:
                    raise ValueError('path references an unknown fragment')
                fids.append(fid)
                volume, offset, count, _digest = fragments[fid]
                identities.append((volume, offset, count))
                if volume in volumes_seen:
                    raise ValueError('a path must use distinct volumes')
                volumes_seen.add(volume)
                total_bytes += count
            length = catalog.lengths[holder]
            if total_bytes != length and total_bytes != length + 1:
                raise ValueError('path byte total must equal range length or '
                                 'one more')
            identity_tuple = tuple(identities)
            if identity_tuple in seen_identities:
                raise ValueError('paths of a range must be distinct')
            seen_identities.add(identity_tuple)
            paths_fids.append(tuple(fids))
            routes.append(identity_tuple)
        range_path_fids.append(tuple(paths_fids))
        range_routes.append(tuple(routes))

    if position != len(data):
        raise ValueError('protected layout has trailing bytes')

    # No two distinct fragments on one volume may overlap (half-open).
    for volume in range(_PROTECT_VOLUMES):
        intervals = sorted(
            (offset, offset + count, fid)
            for fid, (vol, offset, count, _digest) in enumerate(fragments)
            if vol == volume)
        previous_end = -1
        for start, end, _fid in intervals:
            if start < previous_end:
                raise ValueError('fragments overlap on a volume')
            if end > volume_lengths[volume]:
                raise ValueError('fragment crosses its volume boundary')
            previous_end = end

    # Any single declared volume may be offline: every range must keep a
    # path built only from the other two volumes.
    for holder, paths in enumerate(range_path_fids):
        for offline_volume in range(_PROTECT_VOLUMES):
            if not any(all(fragments[fid][0] != offline_volume
                           for fid in path) for path in paths):
                raise ValueError(
                    'range %d has no recovery path without volume %d'
                    % (holder, offline_volume))

    return _ProtectedLayout(tuple(volume_lengths), tuple(fragments),
                           tuple(range_routes), tuple(range_path_fids))


class ProtectedSymbolLookup:
    """Query a three-volume protected archive without reading volumes.

    Construction validates the build/catalog binding, the layout structure,
    fragment boundaries and overlaps, and the single-volume-offline
    guarantee.  ``routes`` only inspects the catalog and layout; ``resolve``
    plans the batch against per-volume readers and byte quotas before any
    reader call.
    """

    def __init__(self, build, catalog, layout):
        build = _require_build(build)
        if not isinstance(catalog, (bytes, bytearray, memoryview)):
            raise ValueError('invalid symbol catalog')
        catalog_bytes = bytes(catalog)
        parsed_catalog = _parse_catalog(catalog_bytes, build)
        if parsed_catalog is None:
            raise ValueError('invalid symbol catalog or build mismatch')
        self._build = build
        self._catalog = parsed_catalog
        self._layout = _parse_protected_layout(
            layout, build, catalog_bytes, parsed_catalog)
        self._fragment_digests = {
            (volume, offset, count): digest
            for volume, offset, count, digest in self._layout.fragments}

    @property
    def volume_lengths(self):
        return self._layout.volume_lengths

    def routes(self, image_offset):
        """Return the published recovery paths for the range at an offset.

        Each path is a tuple of complete fragment identities
        ``(volume, offset, count)`` in reconstruction order.  A catalog
        gap (no symbol covers the offset) returns ``()``.  This method never
        reads a volume.
        """
        _require_u64(image_offset, 'image offset')
        located = self._catalog.locate(image_offset)
        if located is None:
            return ()
        holder = located[0]
        return self._layout.range_routes[holder]

    @staticmethod
    def _validate_readers(readers):
        if not isinstance(readers, (list, tuple)) or len(readers) != 3:
            raise ValueError('readers must be a 3-element sequence')
        validated = []
        for reader in readers:
            if reader is not None and not callable(reader):
                raise ValueError('each reader must be callable or None')
            validated.append(reader)
        return tuple(validated)

    @staticmethod
    def _validate_byte_limits(byte_limits):
        if not isinstance(byte_limits, (list, tuple)) or \
                len(byte_limits) != 3:
            raise ValueError('byte_limits must be a 3-element sequence')
        limits = []
        for limit in byte_limits:
            if type(limit) is not int or not 0 <= limit <= _MAX_MAX_BYTES:
                raise ValueError('each byte limit must be an integer in '
                                 '0..192 KiB (booleans are rejected)')
            limits.append(limit)
        return tuple(limits)

    @staticmethod
    def _validate_protected_requests(requests):
        if not isinstance(requests, (list, tuple)) or \
                not 1 <= len(requests) <= _MAX_REQUESTS:
            raise ValueError('requests must contain 1..12 rows')
        asks = []
        for request in requests:
            if not isinstance(request, (list, tuple)) or len(request) != 2:
                raise ValueError('invalid request row')
            image_offset, critical = request
            _require_u64(image_offset, 'image offset')
            if not isinstance(critical, bool):
                raise ValueError('critical flag must be a boolean')
            asks.append((image_offset, critical))
        return tuple(asks)

    def resolve(self, requests, *, readers, byte_limits):
        asks = self._validate_protected_requests(requests)
        reader_tuple = self._validate_readers(readers)
        limits = self._validate_byte_limits(byte_limits)
        # No reader is touched until the whole batch and all parameters are
        # validated and the reservation is decided.
        catalog = self._catalog
        n_positions = len(asks)

        classifications = []
        candidates = []
        for position, (image_offset, critical) in enumerate(asks):
            located = catalog.locate(image_offset)
            if located is None:
                classifications.append(('gap', None))
                continue
            holder, record, symbol_start = located
            all_paths = self._layout.range_routes[holder]
            online_paths = tuple(
                path for path in all_paths
                if all(reader_tuple[identity[0]] is not None
                       for identity in path))
            if not online_paths:
                classifications.append(('unavailable', None))
                continue
            candidate = {
                'position': position,
                'critical': critical,
                'image_offset': image_offset,
                'symbol_start': symbol_start,
                'holder': holder,
                'record': record,
                'paths': online_paths,
            }
            classifications.append(('candidate', candidate))
            candidates.append(candidate)

        chosen_mask, chosen_allocation = self._plan(
            candidates, n_positions, limits)

        selected_positions = {
            candidate['position']
            for index, candidate in enumerate(candidates)
            if (chosen_mask >> index) & 1}
        chosen_path_by_holder = chosen_allocation

        # Read the selected allocation.  Each unique fragment is requested
        # at most once per batch; a failed fragment only fails the ranges
        # that depend on it, and the rest of the batch continues.
        payload_by_holder = {}
        fetched = {}
        # Read selected ranges in first-request-appearance order.
        ordered_holders = []
        for candidate in candidates:
            holder = candidate['holder']
            if holder in chosen_path_by_holder and holder not in ordered_holders:
                ordered_holders.append(holder)

        for holder in ordered_holders:
            path = chosen_path_by_holder[holder]
            pieces = []
            range_ok = True
            for identity in path:
                if identity in fetched:
                    data = fetched[identity]
                else:
                    data = self._read_fragment(identity,
                                               reader_tuple[identity[0]])
                    fetched[identity] = data
                if data is None:
                    range_ok = False
                    break  # no need for the rest of this range's path
                pieces.append(data)
            if not range_ok:
                payload_by_holder[holder] = None
                continue
            assembled = b''.join(pieces)
            payload_by_holder[holder] = self._verify_range(holder, assembled)

        results = [None] * n_positions
        for position, (kind, candidate) in enumerate(classifications):
            image_offset = asks[position][0]
            if kind == 'gap':
                results[position] = ('symbol gap', '', 0)
                continue
            if kind == 'unavailable':
                results[position] = ('symbols unavailable', '', 0)
                continue
            if position not in selected_positions:
                results[position] = ('over budget', '', 0)
                continue
            payload = payload_by_holder.get(candidate['holder'])
            if payload is None:
                results[position] = ('symbols unavailable', '', 0)
                continue
            name = _record_name(payload, candidate['record'])
            if name is None:
                results[position] = ('symbols unavailable', '', 0)
                continue
            displacement = image_offset - candidate['symbol_start']
            results[position] = ('resolved', name, displacement)
        return tuple(results)

    def _read_fragment(self, identity, reader):
        _volume, offset, count = identity
        try:
            data = reader(offset, count)
        except Exception:
            return None
        if not isinstance(data, (bytes, bytearray)) or len(data) != count:
            return None
        if hashlib.sha256(bytes(data)).digest() != \
                self._fragment_digests[identity]:
            return None
        return bytes(data)

    def _verify_range(self, holder, assembled):
        digest = self._catalog.digests[holder]
        length = self._catalog.lengths[holder]
        if len(assembled) == length:
            candidates = (assembled,)
        elif len(assembled) == length + 1:
            # Layouts produced here are exact-length; this only honours the
            # allowed one-extra-byte path form by trying either trim.
            candidates = (assembled[:length], assembled[1:])
        else:
            return None
        for candidate in candidates:
            if hashlib.sha256(candidate).digest() == digest:
                return candidate
        return None

    def _plan(self, candidates, n_positions, limits):
        """Choose the optimal frame mask and path allocation.

        Masks over the candidate frames are ordered by the mandated
        objective (critical count, total count, earliest request bits);
        for each mask the feasible path assignments of its selected ranges
        are searched and the cheapest/lex-smallest allocation is kept.  The
        first mask with any feasible allocation wins, so all decisions are
        fixed before the first reader call.
        """
        candidate_count = len(candidates)
        masks = []
        for mask in range(1 << candidate_count):
            critical = 0
            bits = [0] * n_positions
            for index, candidate in enumerate(candidates):
                if (mask >> index) & 1:
                    critical += 1 if candidate['critical'] else 0
                    bits[candidate['position']] = 1
            total = sum(bits)
            masks.append(((critical, total, tuple(bits)), mask))
        masks.sort(key=lambda item: item[0], reverse=True)

        for _key, mask in masks:
            selected_indexes = [index for index in range(candidate_count)
                                if (mask >> index) & 1]
            if not selected_indexes:
                return mask, {}
            # Selected logical ranges in first-request-appearance order.
            holder_order = []
            holder_paths = {}
            for index in selected_indexes:
                holder = candidates[index]['holder']
                if holder not in holder_paths:
                    holder_order.append(holder)
                    holder_paths[holder] = candidates[index]['paths']
            allocation = self._best_allocation(holder_order, holder_paths,
                                               limits)
            if allocation is not None:
                return mask, allocation
        return 0, {}

    @staticmethod
    def _best_allocation(holder_order, holder_paths, limits):
        """Return ``{holder: path}`` for the best feasible assignment.

        Allocations are compared by ``(union physical byte total, sorted
        complete fragment identity tuple)`` lexicographically smallest.
        """
        best_key = None
        best_choice = None
        choice = {}
        ledger = [0, 0, 0]
        seen = set()

        def search(depth):
            nonlocal best_key, best_choice
            if depth == len(holder_order):
                if any(ledger[v] > limits[v] for v in range(3)):
                    return
                key = (sum(ledger), tuple(sorted(seen)))
                if best_key is None or key < best_key:
                    best_key = key
                    best_choice = dict(choice)
                return
            holder = holder_order[depth]
            for path in holder_paths[holder]:
                added = []
                for identity in path:
                    if identity not in seen:
                        seen.add(identity)
                        ledger[identity[0]] += identity[2]
                        added.append(identity)
                choice[holder] = path
                # Quotas only shrink as more fragments are added.
                if all(ledger[v] <= limits[v] for v in range(3)):
                    search(depth + 1)
                del choice[holder]
                for identity in added:
                    seen.discard(identity)
                    ledger[identity[0]] -= identity[2]

        search(0)
        return best_choice


# --------------------------------------------------------------------------
# Capture diagnosis
#
# A batch pairs clock domains (each with one shared integer offset chosen
# anywhere in a closed range), spacetime mapping observations (half-open
# time x address boxes), and sampled frames (domain, tick, pc).  The goal is
# to attribute every frame to the build locations its allowed calibrations
# reach, to roll frames up into maximal mergeable groups, and to diagnose the
# requested pairs with an earliest counterexample witness.
#
# The state of one frame over its offset range is a canonical partition into
# runs labelled mapped ``(build, image_offset)``, explicitly unmapped, or
# unknown.  Offset ranges may span 10**12 integers, so runs (not offsets) are
# the unit of analysis.  At most 131,072 frame/observation intersections
# may exist in a batch, which keeps the enumerated work linear in the
# evidence; two observations overlapping in both time and address invalidate
# the whole batch even when no frame touches the overlap.
# --------------------------------------------------------------------------

_DIAG_MAX_DOMAINS = 64
_DIAG_MAX_OBSERVATIONS = 65_536
_DIAG_MAX_SAMPLES = 32_768
_DIAG_MAX_PAIRS = 64
_DIAG_MAX_INTERSECTIONS = 131_072

_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1
_U64_MAX = (1 << 64) - 1
_U64_END = 1 << 64
_TIME_END_LIMIT = 1 << 63

# Run label tags.  A run is a half-open offset interval ``(start, end)``
# with one constant label.  Mapped runs carry ``(build, image_offset)``.
_R_UNKNOWN = 0
_R_UNMAPPED = 1
_R_MAPPED = 2


def _diag_require_int(value, what):
    if type(value) is not int:
        raise ValueError('invalid ' + what)
    return value


def _diag_validate_clock_bounds(clock_bounds):
    if not isinstance(clock_bounds, dict):
        raise ValueError('clock_bounds must be a dictionary')
    if not 1 <= len(clock_bounds) <= _DIAG_MAX_DOMAINS:
        raise ValueError('clock_bounds must contain 1..64 domains')
    bounds = {}
    for domain, span in clock_bounds.items():
        if not _valid_build(domain):
            raise ValueError('invalid clock domain identity')
        if not isinstance(span, (list, tuple)) or len(span) != 2:
            raise ValueError('clock offset bound must be a (lo, hi) row')
        lo, hi = span
        _diag_require_int(lo, 'clock offset')
        _diag_require_int(hi, 'clock offset')
        if not _I64_MIN <= lo <= _I64_MAX or not _I64_MIN <= hi <= _I64_MAX:
            raise ValueError('clock offset out of signed 64-bit range')
        if lo > hi:
            raise ValueError('clock offset bounds are reversed')
        bounds[domain] = (lo, hi)
    return bounds


def _diag_validate_observations(observations):
    if not isinstance(observations, (list, tuple)):
        raise ValueError('observations must be a sequence')
    if len(observations) > _DIAG_MAX_OBSERVATIONS:
        raise ValueError('too many observations')
    rows = []
    for row in observations:
        if not isinstance(row, (list, tuple)) or len(row) != 6:
            raise ValueError('invalid observation row')
        time_start, time_end, pc_start, pc_end, build, image_start = row

        _diag_require_int(time_start, 'observation time start')
        if not _I64_MIN <= time_start <= _I64_MAX:
            raise ValueError('observation time start out of signed 64-bit range')

        _diag_require_int(time_end, 'observation time end')
        if time_end <= time_start or time_end > _TIME_END_LIMIT:
            raise ValueError('invalid observation time interval')

        _diag_require_int(pc_start, 'observation pc start')
        if not 0 <= pc_start <= _U64_MAX:
            raise ValueError('observation pc start out of unsigned 64-bit range')

        _diag_require_int(pc_end, 'observation pc end')
        if pc_end <= pc_start or pc_end > _U64_END:
            raise ValueError('invalid observation address interval')

        if build is None:
            if image_start is not None:
                raise ValueError('unmapped observation must have null image start')
            norm_build = None
            norm_image_start = None
        else:
            if not _valid_build(build):
                raise ValueError('invalid observation build identity')
            _diag_require_int(image_start, 'observation image start')
            if not 0 <= image_start <= _U64_MAX:
                raise ValueError('observation image start out of unsigned 64-bit range')
            # The last address covered by the half-open interval is
            # pc_end - 1; its image offset is the observation's last one.
            last_image_offset = image_start + pc_end - pc_start - 1
            if not 0 <= last_image_offset <= _U64_MAX:
                raise ValueError('last observation image offset out of unsigned 64-bit range')
            norm_build = build
            norm_image_start = image_start

        rows.append((time_start, time_end, pc_start, pc_end,
                     norm_build, norm_image_start))
    return rows


def _diag_validate_samples(samples, bounds):
    if not isinstance(samples, (list, tuple)) or not 1 <= len(samples) <= _DIAG_MAX_SAMPLES:
        raise ValueError('samples must contain 1..32768 rows')
    rows = []
    for row in samples:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            raise ValueError('invalid sample row')
        domain, tick, pc = row
        if not isinstance(domain, str) or domain not in bounds:
            raise ValueError('sample domain is not registered in clock_bounds')
        _diag_require_int(tick, 'sample tick')
        if not _I64_MIN <= tick <= _I64_MAX:
            raise ValueError('sample tick out of signed 64-bit range')
        _diag_require_int(pc, 'sample pc')
        if not 0 <= pc <= _U64_MAX:
            raise ValueError('sample pc out of unsigned 64-bit range')
        lo, hi = bounds[domain]
        time_lo = tick + lo
        time_hi = tick + hi
        if not _I64_MIN <= time_lo <= _I64_MAX or not _I64_MIN <= time_hi <= _I64_MAX:
            raise ValueError('calibrated sample time out of signed 64-bit range')
        rows.append((domain, tick, pc, time_lo, time_hi))
    return rows


def _diag_validate_pairs(pairs, sample_count):
    if not isinstance(pairs, (list, tuple)) or len(pairs) > _DIAG_MAX_PAIRS:
        raise ValueError('pairs must contain at most 64 rows')
    rows = []
    for row in pairs:
        if not isinstance(row, (list, tuple)) or len(row) != 2:
            raise ValueError('invalid pair row')
        left, right = row
        _diag_require_int(left, 'pair left position')
        _diag_require_int(right, 'pair right position')
        if not 0 <= left < sample_count or not 0 <= right < sample_count:
            raise ValueError('pair position out of sample range')
        rows.append((left, right))
    return rows


def _diag_validate(clock_bounds, observations, samples, pairs):
    bounds = _diag_validate_clock_bounds(clock_bounds)
    obs = _diag_validate_observations(observations)
    frames = _diag_validate_samples(samples, bounds)
    pair_rows = _diag_validate_pairs(pairs, len(frames))
    return bounds, obs, frames, pair_rows


def _diag_rectangles_overlap(obs):
    """Return True if any two observations overlap in both time and address.

    Half-open intervals: ``[a, b)`` and ``[c, d)`` overlap iff
    ``max(a, c) < min(b, d)``, so touching boundaries are legal.  A time
    sweep keeps time-active observations; a segment tree over compressed
    address starts stores the maximum active address end and answers the
    dynamic interval-overlap query in O(log N).
    """
    count = len(obs)
    if count < 2:
        return False

    starts = sorted({row[2] for row in obs})
    start_index = {value: i for i, value in enumerate(starts)}
    coordinate_count = len(starts)
    size = 1
    while size < coordinate_count:
        size <<= 1

    # Segment tree leaf value = maximum active pc_end at that pc_start.
    tree = [-1] * (2 * size)
    heaps = [[] for _ in range(coordinate_count)]
    active = [True] * count

    def refresh(coord):
        heap = heaps[coord]
        while heap and not active[heap[0][1]]:
            heapq.heappop(heap)
        tree[size + coord] = -heap[0][0] if heap else -1
        node = (size + coord) >> 1
        while node:
            left_value = tree[node << 1]
            right_value = tree[node << 1 | 1]
            tree[node] = left_value if left_value >= right_value else right_value
            node >>= 1

    order = sorted(range(count),
                   key=lambda oid: (obs[oid][0], obs[oid][1],
                                    obs[oid][2], obs[oid][3]))
    time_heap = []
    for oid in order:
        time_start, time_end, pc_start, pc_end = obs[oid][:4]

        # Observations ending at or before this start only touch (or lie
        # before) the current interval; half-open touching is legal.
        while time_heap and time_heap[0][0] <= time_start:
            _end, expired = heapq.heappop(time_heap)
            active[expired] = False
            refresh(start_index[obs[expired][2]])

        # Any active address interval [s', e') overlaps [pc_start, pc_end)
        # iff s' < pc_end and e' > pc_start.  The prefix of starts below
        # pc_end is queried for its maximum end.
        prefix = bisect.bisect_left(starts, pc_end)
        left = size
        right = size + prefix
        max_end = -1
        while left < right:
            if left & 1:
                if tree[left] > max_end:
                    max_end = tree[left]
                left += 1
            if right & 1:
                right -= 1
                if tree[right] > max_end:
                    max_end = tree[right]
            left >>= 1
            right >>= 1
        if max_end > pc_start:
            return True

        coord = start_index[pc_start]
        heapq.heappush(heaps[coord], (-pc_end, oid))
        active[oid] = True
        refresh(coord)
        heapq.heappush(time_heap, (time_end, oid))

    return False


def _diag_build_address_index(obs, frames):
    """Build the address-stabbing index used for per-frame evidence.

    Address endpoints and every sample pc are coordinate-compressed.  Each
    observation's address range is inserted into the canonical nodes of an
    iterative segment tree over coordinate indices.  A frame pc walks the
    leaf-to-root path and therefore sees every observation whose address
    interval contains it exactly once.

    Every node's observation list is sorted by time interval.  Observations
    sharing a node all cover the node's first coordinate, so batch validity
    forces their time intervals to be pairwise disjoint; the observations
    intersecting a frame's possible time window are then one contiguous slice
    found with two binary searches.
    """
    coordinates = set()
    for row in obs:
        coordinates.add(row[2])
        coordinates.add(row[3])
    for _domain, _tick, pc, _time_lo, _time_hi in frames:
        coordinates.add(pc)
    coords = sorted(coordinates)
    coord_index = {value: i for i, value in enumerate(coords)}
    coordinate_count = len(coords)

    size = 1
    while size < coordinate_count:
        size <<= 1
    nodes = [None] * (2 * size)

    for oid, row in enumerate(obs):
        pc_start, pc_end = row[2], row[3]
        left = coord_index[pc_start] + size
        right = coord_index[pc_end] + size
        while left < right:
            if left & 1:
                bucket = nodes[left]
                if bucket is None:
                    nodes[left] = [oid]
                else:
                    bucket.append(oid)
                left += 1
            if right & 1:
                right -= 1
                bucket = nodes[right]
                if bucket is None:
                    nodes[right] = [oid]
                else:
                    bucket.append(oid)
            left >>= 1
            right >>= 1

    # Replace each bucket with (sorted ids, sorted starts, sorted ends).
    for node in range(1, 2 * size):
        bucket = nodes[node]
        if bucket is None:
            continue
        bucket.sort(key=lambda oid: (obs[oid][0], obs[oid][1]))
        starts = tuple(obs[oid][0] for oid in bucket)
        ends = tuple(obs[oid][1] for oid in bucket)
        nodes[node] = (tuple(bucket), starts, ends)

    return coords, coord_index, size, nodes


def _diag_canonical_runs(raw_segments, domain_lo, domain_hi_exclusive):
    """Merge clipped evidence segments into a complete canonical run partition."""
    raw_segments.sort(key=lambda segment: segment[0])
    runs = []
    position = domain_lo
    for start, end, tag, build, image_offset in raw_segments:
        if start > position:
            runs.append((position, start, _R_UNKNOWN, None, None))
            position = start
        if (runs and runs[-1][1] == start and runs[-1][2] == tag
                and runs[-1][3] == build and runs[-1][4] == image_offset):
            runs[-1] = (runs[-1][0], end, tag, build, image_offset)
        else:
            runs.append((start, end, tag, build, image_offset))
        position = end
    if position < domain_hi_exclusive:
        runs.append((position, domain_hi_exclusive, _R_UNKNOWN, None, None))
    return tuple(runs)


def _diag_frame_status(runs):
    has_unknown = any(run[2] == _R_UNKNOWN for run in runs)
    has_unmapped = any(run[2] == _R_UNMAPPED for run in runs)
    locations = tuple(sorted({
        (run[3], run[4]) for run in runs if run[2] == _R_MAPPED
    }))
    if has_unknown:
        status = 'unknown'
    elif all(run[2] == _R_UNMAPPED for run in runs):
        status = 'unmapped'
    elif not has_unmapped and len(locations) == 1:
        status = 'exact'
    else:
        status = 'ambiguous'
    return status, locations, has_unknown, has_unmapped


def _diag_labels_conflict(left_run, right_run):
    """Whether two definite labels at one joint choice prove a difference."""
    left_tag = left_run[2]
    right_tag = right_run[2]
    if left_tag == _R_MAPPED and right_tag == _R_MAPPED:
        return left_run[3] != right_run[3] or left_run[4] != right_run[4]
    if left_tag == _R_MAPPED and right_tag == _R_UNMAPPED:
        return True
    if left_tag == _R_UNMAPPED and right_run[2] == _R_MAPPED:
        return True
    # Unknown never proves a difference; two confirmed-unmapped also agree
    # in being unmapped and therefore do not contradict.
    return False


def _diag_pair_same_domain(left_runs, right_runs):
    # One shared offset variable: universal agreement means the canonical
    # label functions are identical and every offset is definitely mapped.
    if left_runs == right_runs and all(
            run[2] == _R_MAPPED for run in left_runs):
        return ('same', None)

    left_index = right_index = 0
    while left_index < len(left_runs) and right_index < len(right_runs):
        left_run = left_runs[left_index]
        right_run = right_runs[right_index]
        overlap_start = max(left_run[0], right_run[0])
        overlap_end = min(left_run[1], right_run[1])
        if overlap_start < overlap_end and _diag_labels_conflict(left_run, right_run):
            # The first integer offset of this overlapping run pair is the
            # earliest counterexample for the shared offset.
            return ('different', (overlap_start, overlap_start))
        if left_run[1] < right_run[1]:
            left_index += 1
        elif left_run[1] > right_run[1]:
            right_index += 1
        else:
            left_index += 1
            right_index += 1
    return ('insufficient', None)


def _diag_pair_cross_domain(left_runs, right_runs):
    # Independent offset variables: universal equality is possible only when
    # both frames are constant at the same definite location.
    if (len(left_runs) == 1 and left_runs[0][2] == _R_MAPPED
            and len(right_runs) == 1 and right_runs[0][2] == _R_MAPPED
            and left_runs[0][3] == right_runs[0][3]
            and left_runs[0][4] == right_runs[0][4]):
        return ('same', None)

    first_mapped = None
    first_unmapped = None
    for index, run in enumerate(right_runs):
        if run[2] == _R_MAPPED and first_mapped is None:
            first_mapped = index
        if run[2] == _R_UNMAPPED and first_unmapped is None:
            first_unmapped = index

    first_location = None
    first_other_location = None
    if first_mapped is not None:
        first_location = (right_runs[first_mapped][3],
                          right_runs[first_mapped][4])
        for index in range(first_mapped + 1, len(right_runs)):
            run = right_runs[index]
            if run[2] == _R_MAPPED and (run[3], run[4]) != first_location:
                first_other_location = index
                break

    # Lexicographic order on (left_offset, right_offset): sweep the left
    # frame's runs from its domain low bound and, within each left run, pick
    # the earliest right run whose definite label contradicts the left label.
    for left_run in left_runs:
        left_tag = left_run[2]
        if left_tag == _R_UNKNOWN:
            continue
        if left_tag == _R_UNMAPPED:
            if first_mapped is not None:
                return ('different',
                        (left_run[0], right_runs[first_mapped][0]))
            continue

        left_location = (left_run[3], left_run[4])
        best_right = first_unmapped
        if first_mapped is not None:
            first_right_run = right_runs[first_mapped]
            if (first_right_run[3], first_right_run[4]) != left_location:
                candidate = first_mapped
            else:
                candidate = first_other_location
            if candidate is not None and (
                    best_right is None or candidate < best_right):
                best_right = candidate
        if best_right is not None:
            return ('different',
                    (left_run[0], right_runs[best_right][0]))

    return ('insufficient', None)


def diagnose_capture(clock_bounds, observations, samples, *, pairs=()):
    """Attribute one captured process batch and roll frames into groups.

    Only the records passed to this call are used; the legacy
    ``SymbolLookup`` / ``PackedSymbolLookup`` entry points keep their
    original behaviour and do not read symbol names here.
    """
    bounds, obs, frame_rows, pair_rows = _diag_validate(
        clock_bounds, observations, samples, pairs)

    if _diag_rectangles_overlap(obs):
        raise ValueError('observations overlap in both time and address')

    _coords, coord_index, tree_size, nodes = _diag_build_address_index(
        obs, frame_rows)

    frame_runs = []
    frame_results = []
    total_intersections = 0

    for position, (domain, tick, pc, time_lo, time_hi) in enumerate(frame_rows):
        domain_lo, domain_hi = bounds[domain]
        domain_hi_exclusive = domain_hi + 1
        coordinate_index = coord_index[pc]
        node = tree_size + coordinate_index

        hit_oids = []
        while node:
            bucket = nodes[node]
            if bucket is not None:
                ids, starts, ends = bucket
                # Integer possible reference times are [time_lo, time_hi],
                # equivalent to the half-open query [time_lo, time_hi + 1).
                slice_left = bisect.bisect_right(ends, time_lo)
                slice_right = bisect.bisect_right(starts, time_hi) - 1
                if slice_left <= slice_right:
                    total_intersections += slice_right - slice_left + 1
                    if total_intersections > _DIAG_MAX_INTERSECTIONS:
                        raise ValueError('too many frame-observation intersections')
                    hit_oids.extend(ids[slice_left:slice_right + 1])
            node >>= 1

        raw_segments = []
        for oid in hit_oids:
            obs_start, obs_end, pc_start, pc_end, build, image_start = obs[oid]
            offset_start = max(domain_lo, obs_start - tick)
            offset_end = min(domain_hi_exclusive, obs_end - tick)
            if offset_start >= offset_end:
                # The slice logic guarantees a positive intersection; keep
                # the guard so the partition stays well formed.
                continue
            if build is None:
                raw_segments.append((offset_start, offset_end,
                                     _R_UNMAPPED, None, None))
            else:
                image_offset = image_start + pc - pc_start
                raw_segments.append((offset_start, offset_end,
                                     _R_MAPPED, build, image_offset))

        runs = _diag_canonical_runs(raw_segments, domain_lo, domain_hi_exclusive)
        frame_runs.append(runs)
        status, locations, has_unknown, has_unmapped = _diag_frame_status(runs)
        frame_results.append((status, locations, has_unknown, has_unmapped))

    # Build the maximal merge partition.  Frames whose offset function is
    # fully mapped and identical within a domain form one equivalence class.
    # Constant single-location classes are exact frames and are additionally
    # merged across domains by their deterministic location.
    same_domain_classes = defaultdict(list)
    exact_location_members = defaultdict(list)
    groups = []

    for position, runs in enumerate(frame_runs):
        status = frame_results[position][0]
        if status == 'exact':
            location = frame_results[position][1][0]
            exact_location_members[location].append(position)
        elif all(run[2] == _R_MAPPED for run in runs):
            domain = frame_rows[position][0]
            same_domain_classes[(domain, runs)].append(position)
        else:
            # Unknown or confirmed-unmapped offsets cannot prove a merge.
            groups.append((position,))

    for members in same_domain_classes.values():
        groups.append(tuple(members))
    for members in exact_location_members.values():
        groups.append(tuple(members))

    groups.sort(key=lambda group: group[0])
    group_tuple = tuple(groups)

    pair_results = []
    for left_position, right_position in pair_rows:
        left_domain = frame_rows[left_position][0]
        right_domain = frame_rows[right_position][0]
        left_runs = frame_runs[left_position]
        right_runs = frame_runs[right_position]
        if left_domain == right_domain:
            pair_results.append(_diag_pair_same_domain(left_runs, right_runs))
        else:
            pair_results.append(_diag_pair_cross_domain(left_runs, right_runs))

    return {
        'frames': tuple(frame_results),
        'groups': group_tuple,
        'pairs': tuple(pair_results),
    }


# --------------------------------------------------------------------------
# One-shot stack-page unwinding with policy-gated recapture
#
# ``unwind_capture`` handles one immutable incident snapshot: exact-build
# mappings, per-build unwind rules, crashed-thread register state and a
# one-shot stream of captured stack pages.  A thread is unwound from its
# crashed (top) frame towards its callers.  Every recovery step reads two
# 8-byte little-endian words from the *current* stack: the saved PC at
# ``sp + pc_delta`` and the saved SP at ``sp + sp_delta``.  A step is:
#
# * proven   - both words captured and every check passes: the next frame
#              is appended;
# * invalid  - the rule cannot run on this stack, a needed slot leaves the
#              stack, or one *already obtained* word alone violates a check
#              (unmappable saved PC, zero call return address, misaligned /
#              out-of-stack / non-monotonic saved SP): the proven prefix is
#              kept and the trace stops ``invalid-frame``;
# * blocked  - no obtained word proves invalidity but one or both words
#              were never captured: the trace stops ``missing-pages`` and
#              names the missing ``(stack, base)`` pages.
#
# The recapture plan re-checks every missing page of a blocked thread
# against ``capture_policy``: a page is requestable only when every byte is
# covered by an allowed range and no byte falls in a denied range.  The
# plan is all-or-nothing per thread - one denied page vetoes the whole
# request.  The policy constrains new captures only; pages already
# delivered unwind regardless.
#
# Pages are validated and spooled to a temporary file in a single pass, so
# page-stream errors surface even when unwinding could have finished
# earlier, an ``OSError`` raised by the page iterator keeps its class, and
# a full 16,384-page capture (64 MiB) never resides in memory.
# --------------------------------------------------------------------------

_UNWIND_MAX_BUILDS = 64
_UNWIND_MAX_RULES = 32_768
_UNWIND_MAX_THREADS = 32
_UNWIND_MAX_PAGES = 16_384
_UNWIND_MAX_POLICY = 4_096
_UNWIND_MAX_FRAMES = 256
_UNWIND_PAGE = 4_096
_UNWIND_MAX_DELTA = 4_096


def _unwind_stack_interval(value, what):
    """Validate a page-aligned non-empty half-open stack interval."""
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        raise ValueError('invalid ' + what)
    start, end = value
    if not _is_int(start) or not 0 <= start <= _MAX_U64:
        raise ValueError('invalid ' + what)
    if not _is_int(end) or not start < end <= _U64_END:
        raise ValueError('invalid ' + what)
    if start % _UNWIND_PAGE or end % _UNWIND_PAGE:
        raise ValueError(what + ' must be page aligned')
    return (start, end)


def _unwind_validate_regions(regions):
    if not isinstance(regions, (list, tuple)):
        raise ValueError('invalid mapped regions')
    if len(regions) > _MAX_REGIONS:
        raise ValueError('too many mapped regions')
    mapped = []
    for region in regions:
        try:
            start = region.start
            end = region.end
            offset = region.offset
            build = region.build
        except AttributeError as exc:
            raise ValueError('invalid mapped region') from exc
        _require_u64(start, 'region start')
        _require_u64(end, 'region end')
        _require_u64(offset, 'region offset')
        _require_build(build)
        if not start < end:
            raise ValueError('invalid mapped region')
        # The last mapped byte's image offset must stay inside u64.
        if offset + (end - start) > _U64_END:
            raise ValueError('mapped region image offset leaves unsigned '
                             '64-bit range')
        mapped.append((start, end, offset, build))
    mapped.sort(key=lambda row: row[0])
    previous = 0
    for row in mapped:
        if row[0] < previous:
            raise ValueError('overlapping mapped regions')
        previous = row[1]
    return mapped


def _unwind_validate_rules(rules):
    if not isinstance(rules, dict):
        raise ValueError('invalid unwind rules')
    if len(rules) > _UNWIND_MAX_BUILDS:
        raise ValueError('too many unwind rule builds')
    total = 0
    compiled = {}
    for build, rows in rules.items():
        _require_build(build)
        if not isinstance(rows, (list, tuple)):
            raise ValueError('invalid unwind rule rows')
        total += len(rows)
        if total > _UNWIND_MAX_RULES:
            raise ValueError('too many unwind rules')
        entries = []
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) != 5:
                raise ValueError('invalid unwind rule row')
            start, end, kind, pc_delta, sp_delta = row
            _require_u64(start, 'rule start')
            if not _is_int(end) or not start < end <= _U64_END:
                raise ValueError('invalid unwind rule interval')
            if kind == 'stop':
                if pc_delta is not None or sp_delta is not None:
                    raise ValueError('stop unwind rule carries word deltas')
            elif kind == 'call' or kind == 'signal':
                if not _is_int(pc_delta) or not _is_int(sp_delta) \
                        or pc_delta == sp_delta \
                        or pc_delta % 8 or sp_delta % 8 \
                        or not 0 <= pc_delta <= _UNWIND_MAX_DELTA \
                        or not 0 <= sp_delta <= _UNWIND_MAX_DELTA:
                    raise ValueError('invalid unwind rule word deltas')
            else:
                raise ValueError('invalid unwind rule kind')
            entries.append((start, end, kind, pc_delta, sp_delta))
        entries.sort(key=lambda row: row[0])
        previous = 0
        for row in entries:
            if row[0] < previous:
                raise ValueError('overlapping unwind rule intervals')
            previous = row[1]
        compiled[build] = ([row[0] for row in entries], entries)
    return compiled


def _unwind_validate_threads(threads):
    if not isinstance(threads, (list, tuple)) \
            or not 1 <= len(threads) <= _UNWIND_MAX_THREADS:
        raise ValueError('invalid thread rows')
    compiled = []
    seen = set()
    for row in threads:
        if not isinstance(row, (list, tuple)) or len(row) != 6:
            raise ValueError('invalid thread row')
        thread_id, pc, sp, active, main, alternate = row
        _require_build(thread_id)  # thread ids use the build-id grammar
        if thread_id in seen:
            raise ValueError('duplicate thread identity')
        seen.add(thread_id)
        _require_u64(pc, 'thread program counter')
        _require_u64(sp, 'thread stack pointer')
        if sp % 8:
            raise ValueError('thread stack pointer is not 8-byte aligned')
        main_interval = _unwind_stack_interval(main, 'main stack')
        if alternate is None:
            alternate_interval = None
        else:
            alternate_interval = _unwind_stack_interval(
                alternate, 'alternate stack')
            if main_interval[0] < alternate_interval[1] \
                    and alternate_interval[0] < main_interval[1]:
                raise ValueError('thread stacks overlap')
        if active == 'main':
            active_interval = main_interval
        elif active == 'alternate' and alternate_interval is not None:
            active_interval = alternate_interval
        else:
            raise ValueError('invalid active stack')
        if sp < active_interval[0] or sp + 8 > active_interval[1]:
            raise ValueError('initial stack slot is outside the active stack')
        compiled.append((thread_id, pc, sp, active,
                         main_interval, alternate_interval))
    return compiled


def _unwind_validate_policy(capture_policy, thread_list, positions):
    if not isinstance(capture_policy, (list, tuple)):
        raise ValueError('invalid capture policy')
    if len(capture_policy) > _UNWIND_MAX_POLICY:
        raise ValueError('too many capture policy rows')
    allows = {}
    denies = {}
    for row in capture_policy:
        if not isinstance(row, (list, tuple)) or len(row) != 5:
            raise ValueError('invalid capture policy row')
        thread_id, stack, start, end, allowed = row
        if not isinstance(allowed, bool):
            raise ValueError('invalid capture policy flag')
        if not isinstance(thread_id, str) or thread_id not in positions:
            raise ValueError('invalid capture policy thread')
        info = thread_list[positions[thread_id]]
        if stack == 'main':
            interval = info[4]
        elif stack == 'alternate' and info[5] is not None:
            interval = info[5]
        else:
            raise ValueError('invalid capture policy stack')
        if not _is_int(start) or not _is_int(end) \
                or not interval[0] <= start < end <= interval[1]:
            raise ValueError('invalid capture policy range')
        table = allows if allowed else denies
        table.setdefault((positions[thread_id], stack), []).append((start, end))
    return allows, denies


def _unwind_pwrite_all(fd, data, offset):
    view = memoryview(data)
    while view:
        written = os.pwrite(fd, view, offset)
        view = view[written:]
        offset += written


def _unwind_ingest_pages(pages, thread_list, positions, fd):
    """Validate and spool the one-shot page stream in a single pass.

    Returns ``{packed_page_key: ordinal}``; page ``ordinal`` lives at file
    offset ``ordinal * 4096``.  Any ``OSError`` raised by the iterator
    itself propagates unchanged.
    """
    index = {}
    count = 0
    last_key = None
    for row in pages:
        if not isinstance(row, (list, tuple)) or len(row) != 4:
            raise ValueError('invalid stack page row')
        thread_id, stack, base, data = row
        if not isinstance(thread_id, str) or thread_id not in positions:
            raise ValueError('invalid stack page thread')
        position = positions[thread_id]
        info = thread_list[position]
        if stack == 'main':
            interval = info[4]
            stack_bit = 1
        elif stack == 'alternate' and info[5] is not None:
            interval = info[5]
            stack_bit = 0
        else:
            raise ValueError('invalid stack page stack')
        if not _is_int(base) or base < 0 or base % _UNWIND_PAGE:
            raise ValueError('invalid stack page base')
        if base < interval[0] or base + _UNWIND_PAGE > interval[1]:
            raise ValueError('stack page is outside its stack')
        if type(data) is not bytes or len(data) != _UNWIND_PAGE:
            raise ValueError('invalid stack page data')
        # Stream order: threads input position, alternate before main,
        # ascending page base; strictness also forbids repeats.
        order_key = (position, stack_bit, base)
        if last_key is not None and order_key <= last_key:
            raise ValueError('stack pages are repeated or out of order')
        last_key = order_key
        if count >= _UNWIND_MAX_PAGES:
            raise ValueError('too many stack pages')
        key = (position * 2 + stack_bit) * _U64_END + base
        _unwind_pwrite_all(fd, data, count * _UNWIND_PAGE)
        index[key] = count
        count += 1
    return index


def _unwind_read_word(index, fd, position, stack, address):
    """Read one captured stack word, or ``None`` when its page is missing."""
    base = address - address % _UNWIND_PAGE
    stack_bit = 1 if stack == 'main' else 0
    key = (position * 2 + stack_bit) * _U64_END + base
    ordinal = index.get(key)
    if ordinal is None:
        return None
    data = os.pread(fd, 8, ordinal * _UNWIND_PAGE + (address - base))
    return struct.unpack('<Q', data)[0]


def _unwind_find_region(mapped, region_starts, pc):
    index = bisect.bisect_right(region_starts, pc) - 1
    if index < 0:
        return None
    row = mapped[index]
    if pc >= row[1]:
        return None
    return row


def _unwind_find_rule(rule_map, build, image_offset):
    entry = rule_map.get(build)
    if entry is None:
        return None
    starts, rows = entry
    index = bisect.bisect_right(starts, image_offset) - 1
    if index < 0:
        return None
    row = rows[index]
    if image_offset >= row[1]:
        return None
    return row


def _unwind_recover(kind, pc_delta, sp_delta, info, position, cur_stack,
                    cur_sp, mapped, region_starts, index, fd):
    """Attempt one call/signal recovery step.

    Returns ``('ok', next_state)``, ``('invalid',)`` or
    ``('missing', missing_pages)``.  A single already-obtained word that
    proves the step invalid decides ``invalid`` even when the other word
    was never captured.
    """
    if kind == 'signal':
        if cur_stack != 'alternate':
            return ('invalid',)  # signal only returns alternate -> main
        target = 'main'
    else:
        target = cur_stack
    interval = info[4] if cur_stack == 'main' else info[5]
    pc_addr = cur_sp + pc_delta
    sp_addr = cur_sp + sp_delta
    if pc_addr < interval[0] or pc_addr + 8 > interval[1] \
            or sp_addr < interval[0] or sp_addr + 8 > interval[1]:
        return ('invalid',)  # a needed word slot leaves the current stack
    pc_word = _unwind_read_word(index, fd, position, cur_stack, pc_addr)
    sp_word = _unwind_read_word(index, fd, position, cur_stack, sp_addr)
    next_lookup = None
    next_region = None
    if pc_word is not None:
        if kind == 'call':
            if pc_word == 0:
                return ('invalid',)  # call return address zero
            next_lookup = pc_word - 1  # return address -> call site
        else:
            next_lookup = pc_word      # interrupted instruction address
        next_region = _unwind_find_region(mapped, region_starts, next_lookup)
        if next_region is None:
            return ('invalid',)
    if sp_word is not None:
        target_interval = info[4] if target == 'main' else info[5]
        if sp_word % 8 or sp_word < target_interval[0] \
                or sp_word + 8 > target_interval[1]:
            return ('invalid',)
        if kind == 'call' \
                and sp_word < cur_sp + max(pc_delta, sp_delta) + 8:
            return ('invalid',)  # saved SP must clear both consumed slots
    if pc_word is None or sp_word is None:
        bases = set()
        if pc_word is None:
            bases.add(pc_addr - pc_addr % _UNWIND_PAGE)
        if sp_word is None:
            bases.add(sp_addr - sp_addr % _UNWIND_PAGE)
        return ('missing', tuple((cur_stack, base) for base in sorted(bases)))
    return ('ok', (target, sp_word, pc_word, next_lookup, next_region))


def _unwind_thread(info, position, mapped, region_starts, rule_map, index, fd):
    thread_id, pc, sp, active, _main, _alternate = info
    region = _unwind_find_region(mapped, region_starts, pc)
    if region is None:
        return (thread_id, (), 'unmapped', ())
    frames = []
    cur_stack = active
    cur_sp = sp
    cur_raw = pc
    cur_lookup = pc
    while True:
        start, _end, offset, build = region
        image_offset = offset + cur_lookup - start
        frames.append((cur_raw, cur_lookup, cur_sp, cur_stack,
                       build, image_offset))
        rule = _unwind_find_rule(rule_map, build, image_offset)
        if rule is None:
            return (thread_id, tuple(frames), 'no-rule', ())
        _start, _rule_end, kind, pc_delta, sp_delta = rule
        if kind == 'stop':
            return (thread_id, tuple(frames), 'end', ())
        if len(frames) >= _UNWIND_MAX_FRAMES:
            # The 256th frame's recovery step is never inspected.
            return (thread_id, tuple(frames), 'limit', ())
        outcome = _unwind_recover(kind, pc_delta, sp_delta, info, position,
                                  cur_stack, cur_sp, mapped, region_starts,
                                  index, fd)
        tag = outcome[0]
        if tag == 'invalid':
            return (thread_id, tuple(frames), 'invalid-frame', ())
        if tag == 'missing':
            return (thread_id, tuple(frames), 'missing-pages', outcome[1])
        cur_stack, cur_sp, cur_raw, cur_lookup, region = outcome[1]


def _unwind_page_permitted(allows, denies, key, base):
    """Whether one whole page may be (re)captured under the policy."""
    hi = base + _UNWIND_PAGE
    for start, end in denies.get(key, ()):
        if start < hi and base < end:
            return False  # one denied byte vetoes the page
    position = base
    for start, end in sorted(allows.get(key, ())):
        if end <= position:
            continue
        if start > position:
            return False  # an uncovered byte gap
        position = end
        if position >= hi:
            return True
    return position >= hi


def unwind_capture(regions, rules, threads, pages, *, capture_policy=()):
    """Unwind every crashed thread of one immutable incident snapshot.

    ``regions`` are the exact-build mappings, ``rules`` maps build IDs to
    unwind rule rows, ``threads`` carries the crashed threads' register
    state and declared stacks, and ``pages`` is a one-shot iterable of
    already captured stack pages.  ``capture_policy`` constrains only new
    captures: a missing page may be requested only when every byte is
    covered by an allowed range and no byte falls in a denied range.

    Returns ``{'traces': (...), 'recapture': (...)}`` with one entry per
    thread in input order.  Invalid metadata or page-stream content raises
    ``ValueError`` (even when unwinding could have finished first); an
    ``OSError`` from the page iterator keeps its class and fails the whole
    batch.  The call is stateless: re-invoke it with the original pages
    plus newly captured ones to continue a blocked trace.
    """
    mapped = _unwind_validate_regions(regions)
    rule_map = _unwind_validate_rules(rules)
    thread_list = _unwind_validate_threads(threads)
    positions = {info[0]: index for index, info in enumerate(thread_list)}
    allows, denies = _unwind_validate_policy(capture_policy, thread_list,
                                             positions)
    region_starts = [row[0] for row in mapped]
    stream = tempfile.TemporaryFile(prefix='.unwind-pages-')
    try:
        fd = stream.fileno()
        index = _unwind_ingest_pages(pages, thread_list, positions, fd)
        traces = []
        recapture = []
        for position, info in enumerate(thread_list):
            trace = _unwind_thread(info, position, mapped, region_starts,
                                   rule_map, index, fd)
            traces.append(trace)
            if trace[2] == 'missing-pages':
                missing = trace[3]
                permitted = all(
                    _unwind_page_permitted(allows, denies, (position, stack),
                                           base)
                    for stack, base in missing)
                if permitted:
                    recapture.append((info[0], 'request', missing))
                else:
                    recapture.append((info[0], 'denied', ()))
            else:
                recapture.append((info[0], 'none', ()))
        return {'traces': tuple(traces), 'recapture': tuple(recapture)}
    finally:
        stream.close()


# --------------------------------------------------------------------------
# Linker-provenance attribution and sampling filters
#
# ``RewriteCapture`` fixes one process address map plus linker provenance
# evidence.  ``origins`` are logical source blocks; ``rewrites`` fold blocks
# together and may lose a branch (``None``).  ``installed`` lists the block
# copies the collector can actually see.  Provenance flows from a rewrite to
# its parents byte-for-byte, so a loaded virtual byte can stand for several
# logical source bytes at once.  ``attribute`` reports every evidenced
# ``(build, image_offset)`` for a PC.  ``plan`` translates subscriptions into
# virtual filter intervals: a virtual byte is collectable only when its
# loaded block has complete evidence and every possible source byte is
# selected by the same subscription.  Provenance sets are kept as integer
# bitsets (deduplicating rewrite paths) and per-origin copy counts are
# maintained as bit-plane counters, so planning never expands the source
# lineage.
# --------------------------------------------------------------------------

_RW_MAX_BLOCKS = 32_768
_RW_MAX_ORIGINS = 8_192
_RW_MAX_INSTALLED = 8_192
_RW_MAX_PARENT_ROWS = 16
_RW_MAX_PARENT_ENTRIES = 131_072
_RW_MAX_WIDTH = 64
_RW_MAX_PCS = 64
_RW_MAX_SUBSCRIPTIONS = 8
_RW_MAX_SLOTS = 8_192
_RW_MAX_WANTS = 8_192


def _rw_rows(value, what):
    if not isinstance(value, (list, tuple)):
        raise ValueError('invalid ' + what)
    return value


def _rw_int(value, what):
    if not _is_int(value):
        raise ValueError('invalid ' + what)
    return value


def _rw_plane_add(planes, bits):
    """Add one to each counter whose origin bit is set (bit-plane counter)."""
    k = 0
    while bits:
        if k == len(planes):
            planes.append(0)
        carry = planes[k] & bits
        planes[k] ^= bits
        bits = carry
        k += 1


def _rw_decode(planes, count):
    """Turn bit planes back into one integer count per origin."""
    result = [0] * count
    for k, plane in enumerate(planes):
        if not plane:
            continue
        value = 1 << k
        while plane:
            low = plane & -plane
            result[low.bit_length() - 1] += value
            plane ^= low
    return result


class RewriteCapture:
    """Fixed process map and linker provenance evidence, reusable queries."""

    def __init__(self, regions, origins, rewrites, installed):
        region_rows = self._validate_regions(regions)
        origin_rows = self._validate_origins(origins)
        rewrite_rows, block_widths = self._validate_rewrites(
            origin_rows, rewrites)
        installed_rows = self._validate_installed(
            installed, block_widths, region_rows)

        total = len(origin_rows) + len(rewrite_rows)
        self._region_starts = [row[0] for row in region_rows]
        self._regions = region_rows
        self._origin_builds = [row[0] for row in origin_rows]
        self._origin_starts = [row[1] for row in origin_rows]
        self._origin_widths = [row[2] for row in origin_rows]
        self._widths = block_widths
        self._installed = installed_rows
        self._installed_starts = [row[0] for row in installed_rows]

        provenance = [0] * total
        complete = [True] * total
        for index in range(len(origin_rows)):
            provenance[index] = 1 << index
        for offset, (_width, parents) in enumerate(rewrite_rows):
            block = len(origin_rows) + offset
            bits = 0
            whole = True
            for parent in parents:
                if parent is None:
                    whole = False
                else:
                    bits |= provenance[parent]
                    if not complete[parent]:
                        whole = False
            provenance[block] = bits
            complete[block] = whole
        self._provenance = provenance
        self._complete = complete
        self._rewrite_rows = rewrite_rows

        total_planes = []
        for _pc, block in installed_rows:
            _rw_plane_add(total_planes, provenance[block])
        self._total_counts = _rw_decode(total_planes, len(origin_rows))
        self._has_origins = bool(origin_rows)

    # -- validation -------------------------------------------------------

    @staticmethod
    def _validate_regions(regions):
        rows = _rw_rows(regions, 'mapped regions')
        if len(rows) > _MAX_REGIONS:
            raise ValueError('too many mapped regions')
        mapped = []
        for region in rows:
            try:
                start = region.start
                end = region.end
                offset = region.offset
                build = region.build
            except AttributeError as exc:
                raise ValueError('invalid mapped region') from exc
            _require_u64(start, 'region start')
            if not _is_int(end) or not start < end <= _U64_END:
                raise ValueError('invalid region end')
            _require_u64(offset, 'region offset')
            _require_build(build)
            if offset + (end - start) > _U64_END:
                raise ValueError('mapped region image offset leaves unsigned '
                                 '64-bit range')
            mapped.append((start, end, offset, build))
        mapped.sort(key=lambda row: row[0])
        previous = 0
        for row in mapped:
            if row[0] < previous:
                raise ValueError('overlapping mapped regions')
            previous = row[1]
        return mapped

    @staticmethod
    def _validate_origins(origins):
        rows = _rw_rows(origins, 'origin blocks')
        if len(rows) > _RW_MAX_ORIGINS:
            raise ValueError('too many origin blocks')
        compiled = []
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) != 3:
                raise ValueError('invalid origin block row')
            build, image_start, width = row
            _require_build(build)
            _require_u64(image_start, 'origin image start')
            if not _is_int(width) or not 1 <= width <= _RW_MAX_WIDTH:
                raise ValueError('invalid origin block width')
            if image_start + width > _U64_END:
                raise ValueError('origin block image range leaves unsigned '
                                 '64-bit range')
            compiled.append((build, image_start, width))
        ordered = sorted(compiled, key=lambda row: (row[0], row[1]))
        previous_build = None
        previous_end = 0
        for build, image_start, width in ordered:
            if build != previous_build:
                previous_build = build
                previous_end = 0
            if image_start < previous_end:
                raise ValueError('overlapping origin blocks in one build')
            previous_end = image_start + width
        return compiled

    @staticmethod
    def _validate_rewrites(origin_rows, rewrites):
        rows = _rw_rows(rewrites, 'rewrite blocks')
        widths = [row[2] for row in origin_rows]
        if len(origin_rows) + len(rows) > _RW_MAX_BLOCKS:
            raise ValueError('too many blocks')
        compiled = []
        parent_entries = 0
        for offset, row in enumerate(rows):
            if not isinstance(row, (list, tuple)) or len(row) != 2:
                raise ValueError('invalid rewrite block row')
            width, parents = row
            if not _is_int(width) or not 1 <= width <= _RW_MAX_WIDTH:
                raise ValueError('invalid rewrite block width')
            if not isinstance(parents, (list, tuple)) \
                    or not 1 <= len(parents) <= _RW_MAX_PARENT_ROWS:
                raise ValueError('invalid rewrite parents')
            parent_entries += len(parents)
            if parent_entries > _RW_MAX_PARENT_ENTRIES:
                raise ValueError('too many rewrite parent entries')
            block = len(origin_rows) + offset
            seen_missing = False
            seen_ints = set()
            compiled_parents = []
            for parent in parents:
                if parent is None:
                    if seen_missing:
                        raise ValueError('duplicate rewrite parent')
                    seen_missing = True
                    compiled_parents.append(None)
                    continue
                if not _is_int(parent) or not 0 <= parent < block:
                    raise ValueError('rewrite parent must be an earlier block')
                if parent in seen_ints:
                    raise ValueError('duplicate rewrite parent')
                if widths[parent] != width:
                    raise ValueError('rewrite parent width mismatch')
                seen_ints.add(parent)
                compiled_parents.append(parent)
            compiled.append((width, tuple(compiled_parents)))
            widths.append(width)
        return compiled, widths

    @staticmethod
    def _validate_installed(installed, widths, region_rows):
        rows = _rw_rows(installed, 'installed blocks')
        if len(rows) > _RW_MAX_INSTALLED:
            raise ValueError('too many installed blocks')
        starts = [row[0] for row in region_rows]
        compiled = []
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) != 2:
                raise ValueError('invalid installed block row')
            pc_start, block = row
            _require_u64(pc_start, 'installed block pc start')
            if not _is_int(block) or not 0 <= block < len(widths):
                raise ValueError('installed block reference is invalid')
            width = widths[block]
            if pc_start + width > _U64_END:
                raise ValueError('installed block leaves unsigned 64-bit range')
            index = bisect.bisect_right(starts, pc_start) - 1
            if index < 0 or pc_start + width > region_rows[index][1]:
                raise ValueError('installed block is not inside a region')
            compiled.append((pc_start, block))
        compiled.sort(key=lambda row: row[0])
        previous = 0
        for pc_start, block in compiled:
            if pc_start < previous:
                raise ValueError('overlapping installed blocks')
            previous = pc_start + widths[block]
        return compiled

    # -- attribution ------------------------------------------------------

    def attribute(self, pcs):
        """Return ``(status, locations)`` for each submitted PC."""
        rows = _rw_rows(pcs, 'program counters')
        if len(rows) > _RW_MAX_PCS:
            raise ValueError('too many program counters')
        asks = [_require_u64(pc, 'program counter') for pc in rows]
        region_starts = self._region_starts
        regions = self._regions
        inst_starts = self._installed_starts
        installed = self._installed
        widths = self._widths
        builds = self._origin_builds
        origins = self._origin_starts
        result = []
        for pc in asks:
            index = bisect.bisect_right(region_starts, pc) - 1
            if index < 0 or pc >= regions[index][1]:
                result.append(('unmapped', ()))
                continue
            index = bisect.bisect_right(inst_starts, pc) - 1
            if index < 0:
                result.append(('unknown', ()))
                continue
            pc_start, block = installed[index]
            if pc >= pc_start + widths[block]:
                result.append(('unknown', ()))
                continue
            relative = pc - pc_start
            bits = self._provenance[block]
            locations = set()
            while bits:
                low = bits & -bits
                origin = low.bit_length() - 1
                locations.add((builds[origin], origins[origin] + relative))
                bits ^= low
            ordered = tuple(sorted(locations))
            if not self._complete[block]:
                result.append(('unknown', ordered))
            elif len(ordered) == 1:
                result.append(('exact', ordered))
            else:
                result.append(('ambiguous', ordered))
        return tuple(result)

    # -- sampling plan ----------------------------------------------------

    def plan(self, subscriptions):
        """Translate subscriptions into configurable virtual filter ranges."""
        rows = _rw_rows(subscriptions, 'subscriptions')
        if len(rows) > _RW_MAX_SUBSCRIPTIONS:
            raise ValueError('too many subscriptions')
        origin_count = len(self._origin_builds)
        compiled = []
        seen_readers = set()
        for row in rows:
            if not isinstance(row, (list, tuple)) or len(row) != 3:
                raise ValueError('invalid subscription row')
            reader_id, slots, wants = row
            _require_build(reader_id)
            if reader_id in seen_readers:
                raise ValueError('duplicate subscription reader')
            seen_readers.add(reader_id)
            if not _is_int(slots) or not 0 <= slots <= _RW_MAX_SLOTS:
                raise ValueError('invalid subscription slot count')
            wants_rows = _rw_rows(wants, 'subscription wants')
            if len(wants_rows) > _RW_MAX_WANTS:
                raise ValueError('too many subscription wants')
            asks = []
            intervals = defaultdict(list)
            for want in wants_rows:
                if not isinstance(want, (list, tuple)) or len(want) != 3:
                    raise ValueError('invalid subscription want row')
                origin, lo, hi = want
                if not _is_int(origin) or not 0 <= origin < origin_count:
                    raise ValueError('subscription want origin is invalid')
                if not _is_int(lo) or not _is_int(hi):
                    raise ValueError('invalid subscription want interval')
                if not 0 <= lo < hi <= self._origin_widths[origin]:
                    raise ValueError('subscription want interval is out of '
                                     'range')
                asks.append((origin, lo, hi))
                intervals[origin].append((lo, hi))
            for spans in intervals.values():
                spans.sort()
                previous_end = 0
                for lo, hi in spans:
                    if lo < previous_end:
                        raise ValueError('overlapping subscription want bytes')
                    previous_end = hi
            compiled.append((reader_id, slots, asks))

        results = []
        for reader_id, slots, asks in compiled:
            results.append(self._plan_one(reader_id, slots, asks))
        return tuple(results)

    def _plan_one(self, reader_id, slots, asks):
        origin_count = len(self._origin_builds)
        selection = [0] * origin_count
        wanted_bytes = set()
        for origin, lo, hi in asks:
            selection[origin] |= ((1 << (hi - lo)) - 1) << lo
            wanted_bytes.update(range(lo, hi))

        total = len(self._widths)
        masks = [0] * total
        for block in range(origin_count):
            masks[block] = selection[block]
        for block in range(origin_count, total):
            width, parents = self._rewrite_rows[block - origin_count]
            mask = (1 << width) - 1
            for parent in parents:
                if parent is None:
                    mask = 0
                    break
                mask &= masks[parent]
            masks[block] = mask

        ranges = []
        for pc_start, block in self._installed:
            mask = masks[block]
            if not mask:
                continue
            width = self._widths[block]
            position = 0
            while position < width:
                if mask & (1 << position):
                    start = position
                    position += 1
                    while position < width and mask & (1 << position):
                        position += 1
                    ranges.append((pc_start + start, pc_start + position))
                else:
                    position += 1
        ranges.sort()
        merged = []
        for start, end in ranges:
            if merged and start <= merged[-1][1]:
                if end > merged[-1][1]:
                    merged[-1] = (merged[-1][0], end)
            else:
                merged.append((start, end))
        needed_slots = len(merged)

        by_byte = {}
        if wanted_bytes:
            wanted_mask = 0
            for position in wanted_bytes:
                wanted_mask |= 1 << position
            planes_by_byte = {}
            for pc_start, block in self._installed:
                width = self._widths[block]
                block_mask = masks[block] & ((1 << width) - 1)
                mask = block_mask & wanted_mask
                if not mask:
                    continue
                bits = self._provenance[block]
                while mask:
                    low = mask & -mask
                    position = low.bit_length() - 1
                    mask ^= low
                    planes = planes_by_byte.get(position)
                    if planes is None:
                        planes = []
                        planes_by_byte[position] = planes
                    _rw_plane_add(planes, bits)
            for position, planes in planes_by_byte.items():
                by_byte[position] = _rw_decode(planes, origin_count)

        coverage = []
        totals = self._total_counts
        for origin, lo, hi in asks:
            full = partial = blocked = absent = 0
            copies = totals[origin]
            for position in range(lo, hi):
                decoded = by_byte.get(position)
                collected = decoded[origin] if decoded is not None else 0
                if copies == 0:
                    absent += 1
                elif collected == 0:
                    blocked += 1
                elif collected == copies:
                    full += 1
                else:
                    partial += 1
            coverage.append((full, partial, blocked, absent))

        if needed_slots > slots:
            return (reader_id, 'slot-limit', (), needed_slots, tuple(coverage))
        return (reader_id, 'ready', tuple(merged), needed_slots,
                tuple(coverage))


# --------------------------------------------------------------------------
# Incremental symbol archives
#
# ``build_symbol_delta`` compares two ``pack_export`` editions of one build
# and emits a manifest plus a literal record file.  The reuse unit is one
# complete name record (two-byte little-endian length prefix plus UTF-8
# name): records with identical length and SHA-256 are referenced from the
# base edition even when their addresses, catalog line numbers or archive
# range positions moved.
#
# ``SymbolDeltaStore`` installs such deltas at an isolated duty station.
# Literals are durably spooled one record at a time into a pre-allocated
# staging body at their final offsets, so an interrupted transfer resumes
# without re-requesting verified records.  A version becomes active only
# after every target range re-verifies; ``snapshot()`` pins one immutable
# edition whose reader keeps working across later installs.
# --------------------------------------------------------------------------

_DELTA_MAX_TARGET_RECORDS = 65_536
_DELTA_MAX_TARGET_RANGES = 8_192
_DELTA_MAX_LITERALS = 65_536

_STORE_META = 'meta.json'
_STORE_VERSIONS = 'versions'
_STORE_STAGING = 'staging'
_STORE_CATALOG = 'catalog.bin'
_STORE_BODY = 'body.bin'
_STORE_MANIFEST = 'manifest.bin'
_STORE_STATE = 'state.bin'
_STORE_SNAPSHOT_LIMIT = 8
_STORE_STATE_MAGIC = b'SDLSTA1\x00'
_STORE_MANIFEST_MAGIC = b'SDLMAN1\x00'
_STORE_DELTA_U32 = struct.Struct('>I')
_STORE_DELTA_U16 = struct.Struct('>H')
_STORE_DELTA_U8 = struct.Struct('>B')
_HEX64_RE = re.compile('[0-9a-f]{64}')


class SymbolDeltaIntegrityError(ValueError):
    """A delta payload failed a content-level integrity check.

    Covers short reads, wrong result types, bad digests, malformed name
    records and any failure to compose a trustworthy target range.  Plain
    argument or manifest-structure errors stay ``ValueError``; underlying
    ``OSError`` instances propagate unchanged.
    """


def _delta_require_int(value, what):
    if type(value) is not int:
        raise ValueError('invalid ' + what)
    return value


def _catalog_identity(catalog_bytes):
    """Strictly parse a catalog and prove its body ranges tile contiguously."""
    data = bytes(catalog_bytes)
    try:
        magic, version, build_len, _reserved, _n_ranges, _n_symbols = \
            _CATALOG_HEADER.unpack_from(data)
    except struct.error as exc:
        raise SymbolDeltaIntegrityError('invalid symbol catalog header') from exc
    if magic != _MAGIC or version != _VERSION:
        raise SymbolDeltaIntegrityError('invalid symbol catalog magic or version')
    position = _CATALOG_HEADER.size
    try:
        build = data[position:position + build_len].decode('ascii')
    except UnicodeDecodeError as exc:
        raise SymbolDeltaIntegrityError('invalid catalog build identity') from exc
    if not _valid_build(build):
        raise SymbolDeltaIntegrityError('invalid catalog build identity')
    catalog = _parse_catalog(data, build)
    if catalog is None:
        raise SymbolDeltaIntegrityError('invalid symbol catalog')
    cursor = 0
    for offset, length in zip(catalog.offsets, catalog.lengths):
        if offset != cursor:
            raise SymbolDeltaIntegrityError(
                'catalog ranges are not contiguous in the archive body')
        cursor += length
    return build, catalog


def _delta_read_full(read_at, offset, count, what):
    """Read exactly ``count`` bytes; short/mistyped reads are integrity faults."""
    try:
        data = read_at(offset, count)
    except (SymbolDeltaIntegrityError, OSError):
        raise
    except Exception as exc:
        raise SymbolDeltaIntegrityError(
            'invalid ' + what + ' reader result') from exc
    if type(data) is not bytes or len(data) != count:
        raise SymbolDeltaIntegrityError('short or mistyped ' + what + ' read')
    return data


def _delta_check_record(data, position):
    """Validate one length-prefixed name record; return its full length."""
    if position + 2 > len(data):
        raise SymbolDeltaIntegrityError('truncated name record')
    name_len = struct.unpack_from('<H', data, position)[0]
    record_len = name_len + 2
    if name_len < 1 or position + record_len > len(data):
        raise SymbolDeltaIntegrityError('invalid name record length')
    try:
        name = data[position + 2:position + record_len].decode('utf-8')
    except UnicodeDecodeError as exc:
        raise SymbolDeltaIntegrityError(
            'name record is not valid UTF-8') from exc
    if not name:
        raise SymbolDeltaIntegrityError('empty symbol name record')
    return record_len


def _delta_iter_records(payload, expected_count):
    """Yield ``(offset, length, record_bytes, digest)`` for a whole range."""
    position = 0
    total = len(payload)
    count = 0
    while position < total:
        record_len = _delta_check_record(payload, position)
        record = bytes(payload[position:position + record_len])
        yield position, record_len, record, hashlib.sha256(record).digest()
        position += record_len
        count += 1
    if position != total:
        raise SymbolDeltaIntegrityError('range is not tiled by name records')
    if count != expected_count:
        raise SymbolDeltaIntegrityError(
            'range record count does not match its catalog')


def _unpack_edition(edition, what):
    if not isinstance(edition, (tuple, list)) or len(edition) != 3:
        raise ValueError('invalid ' + what + ' edition')
    build, catalog, read_at = edition
    _require_build(build)
    if not isinstance(catalog, (bytes, bytearray, memoryview)):
        raise ValueError('invalid ' + what + ' catalog')
    if not callable(read_at):
        raise ValueError('invalid ' + what + ' reader')
    catalog_bytes = bytes(catalog)
    parsed_build, parsed = _catalog_identity(catalog_bytes)
    if parsed_build != build:
        raise SymbolDeltaIntegrityError(
            what + ' catalog build identity mismatch')
    return catalog_bytes, parsed, read_at


def build_symbol_delta(base, target, destination):
    """Build an incremental manifest and literal record file.

    ``base`` and ``target`` are ``(build, catalog, read_at)`` editions from
    ``pack_export``.  Each catalog-declared range of each edition is read at
    most once.  Records shared by digest and length are referenced from the
    base edition (smallest range/record position wins); every other target
    record is written to ``destination`` once, in first-appearance order.
    On failure the existing ``destination`` bytes are untouched and the
    temporary output is removed.
    """
    base_catalog_bytes, base_cat, base_read = _unpack_edition(base, 'base')
    target_catalog_bytes, target_cat, target_read = _unpack_edition(
        target, 'target')
    if len(target_cat.first) > _DELTA_MAX_TARGET_RANGES:
        raise ValueError('delta describes too many target ranges')
    if len(target_cat.starts) > _DELTA_MAX_TARGET_RECORDS:
        raise ValueError('delta describes too many target records')

    destination_path = Path(destination)
    if not destination_path.parent.is_dir():
        raise ValueError('delta destination parent directory must exist')

    # Index every reusable base record by (full length, digest).  Each base
    # range is read exactly once and fully verified before it contributes.
    base_index = {}
    for holder, (offset, length, digest, count) in enumerate(zip(
            base_cat.offsets, base_cat.lengths, base_cat.digests,
            base_cat.counts)):
        chunk = _delta_read_full(base_read, offset, length, 'base range')
        if hashlib.sha256(chunk).digest() != digest:
            raise SymbolDeltaIntegrityError('base range digest mismatch')
        for record_index, (_rec_offset, record_len, record,
                           record_digest) in enumerate(
                _delta_iter_records(chunk, count)):
            key = (record_len, record_digest)
            if key not in base_index:
                base_index[key] = (holder, record_index)

    handle, temporary = tempfile.mkstemp(
        prefix='.symbol-delta-', suffix='.tmp',
        dir=str(destination_path.parent))
    ranges_out = []
    literals = []
    literal_index = {}
    total_target_records = 0
    try:
        with os.fdopen(handle, 'wb') as stream:
            literal_cursor = 0
            for holder, (offset, length, digest, count) in enumerate(zip(
                    target_cat.offsets, target_cat.lengths,
                    target_cat.digests, target_cat.counts)):
                chunk = _delta_read_full(target_read, offset, length,
                                         'target range')
                if hashlib.sha256(chunk).digest() != digest:
                    raise SymbolDeltaIntegrityError(
                        'target range digest mismatch')
                descriptors = []
                for record_index, (_rec_offset, record_len, record,
                                   record_digest) in enumerate(
                        _delta_iter_records(chunk, count)):
                    total_target_records += 1
                    if total_target_records > _DELTA_MAX_TARGET_RECORDS:
                        raise ValueError(
                            'delta describes too many target records')
                    key = (record_len, record_digest)
                    source = base_index.get(key)
                    if source is not None:
                        descriptors.append(
                            ('copy', record_len, source[0], source[1]))
                        continue
                    literal_row = literal_index.get(key)
                    if literal_row is None:
                        stream.write(record)
                        literal_row = len(literals)
                        literals.append((literal_cursor, record_len,
                                         record_digest.hex()))
                        literal_index[key] = literal_row
                        literal_cursor += record_len
                        if len(literals) > _DELTA_MAX_LITERALS:
                            raise ValueError('delta contains too many '
                                             'new records')
                    descriptors.append(
                        ('literal', record_len, literal_row))
                if sum(item[1] for item in descriptors) != length:
                    raise SymbolDeltaIntegrityError(
                        'target range is not fully described by the delta')
                ranges_out.append(tuple(descriptors))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, str(destination_path))
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise

    return {
        'base': hashlib.sha256(base_catalog_bytes).hexdigest(),
        'target': hashlib.sha256(target_catalog_bytes).hexdigest(),
        'ranges': tuple(ranges_out),
        'literals': tuple(literals),
    }


def _validate_delta_manifest(delta):
    """Validate the public manifest shape (lists from JSON round trips too)."""
    if not isinstance(delta, dict):
        raise ValueError('invalid delta manifest')
    for key in ('base', 'target', 'ranges', 'literals'):
        if key not in delta:
            raise ValueError('delta manifest is missing ' + key)
    base_hex = delta['base']
    target_hex = delta['target']
    if not isinstance(base_hex, str) or _HEX64_RE.fullmatch(base_hex) is None:
        raise ValueError('invalid delta base digest')
    if not isinstance(target_hex, str) or \
            _HEX64_RE.fullmatch(target_hex) is None:
        raise ValueError('invalid delta target digest')

    raw_literals = delta['literals']
    if not isinstance(raw_literals, (list, tuple)):
        raise ValueError('invalid delta literals')
    if len(raw_literals) > _DELTA_MAX_LITERALS:
        raise ValueError('delta contains too many new records')
    literals = []
    cursor = 0
    for row in raw_literals:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            raise ValueError('invalid delta literal row')
        offset, length, digest_hex = row
        _delta_require_int(offset, 'literal offset')
        _delta_require_int(length, 'literal length')
        if offset < 0 or offset != cursor:
            raise ValueError('delta literals are not contiguous')
        if not 3 <= length <= _MAX_NAME_BYTES + 2:
            raise ValueError('invalid delta literal length')
        if not isinstance(digest_hex, str) or \
                _HEX64_RE.fullmatch(digest_hex) is None:
            raise ValueError('invalid delta literal digest')
        literals.append((offset, length, digest_hex))
        cursor += length

    raw_ranges = delta['ranges']
    if not isinstance(raw_ranges, (list, tuple)):
        raise ValueError('invalid delta ranges')
    if len(raw_ranges) > _DELTA_MAX_TARGET_RANGES:
        raise ValueError('delta describes too many target ranges')
    ranges_out = []
    range_sums = []
    total_records = 0
    for descriptors in raw_ranges:
        if not isinstance(descriptors, (list, tuple)) or not descriptors:
            raise ValueError('invalid delta range descriptor list')
        out = []
        range_sum = 0
        for desc in descriptors:
            if not isinstance(desc, (list, tuple)):
                raise ValueError('invalid delta descriptor')
            kind = desc[0]
            if kind == 'copy':
                if len(desc) != 4:
                    raise ValueError('invalid delta copy descriptor')
                _, length, source_range, source_record = desc
                _delta_require_int(length, 'copy length')
                _delta_require_int(source_range, 'copy source range')
                _delta_require_int(source_record, 'copy source record')
                if not 3 <= length <= _MAX_NAME_BYTES + 2 \
                        or source_range < 0 or source_record < 0:
                    raise ValueError('invalid delta copy descriptor')
                out.append(('copy', length, source_range, source_record))
            elif kind == 'literal':
                if len(desc) != 3:
                    raise ValueError('invalid delta literal descriptor')
                _, length, index = desc
                _delta_require_int(length, 'literal descriptor length')
                _delta_require_int(index, 'literal index')
                if not 3 <= length <= _MAX_NAME_BYTES + 2:
                    raise ValueError('invalid delta literal descriptor')
                if not 0 <= index < len(literals):
                    raise ValueError('delta literal index is out of range')
                if length != literals[index][1]:
                    raise ValueError(
                        'delta literal length does not match its row')
                out.append(('literal', length, index))
            else:
                raise ValueError('invalid delta descriptor kind')
            range_sum += length
            total_records += 1
        ranges_out.append(tuple(out))
        range_sums.append(range_sum)
    if total_records > _DELTA_MAX_TARGET_RECORDS:
        raise ValueError('delta describes too many target records')
    normalized = {
        'base': base_hex,
        'target': target_hex,
        'ranges': tuple(ranges_out),
        'literals': tuple(literals),
    }
    return normalized, tuple(range_sums)


def _encode_manifest(delta):
    """Compact binary encoding of a normalized manifest (staging bookkeeping."""
    out = bytearray(_STORE_MANIFEST_MAGIC)
    out += bytes.fromhex(delta['base'])
    out += bytes.fromhex(delta['target'])
    out += _STORE_DELTA_U32.pack(len(delta['ranges']))
    for descriptors in delta['ranges']:
        out += _STORE_DELTA_U32.pack(len(descriptors))
        for desc in descriptors:
            if desc[0] == 'copy':
                _, length, source_range, source_record = desc
                out += _STORE_DELTA_U8.pack(0)
                out += _STORE_DELTA_U16.pack(length)
                out += _STORE_DELTA_U16.pack(source_range)
                out += _STORE_DELTA_U16.pack(source_record)
            else:
                _, length, index = desc
                out += _STORE_DELTA_U8.pack(1)
                out += _STORE_DELTA_U16.pack(length)
                out += _STORE_DELTA_U32.pack(index)
    out += _STORE_DELTA_U32.pack(len(delta['literals']))
    for offset, length, digest_hex in delta['literals']:
        out += _STORE_DELTA_U32.pack(offset)
        out += _STORE_DELTA_U16.pack(length)
        out += bytes.fromhex(digest_hex)
    return bytes(out)


def _pwrite_all(fd, data, offset):
    view = memoryview(data)
    while view:
        written = os.pwrite(fd, view, offset)
        view = view[written:]
        offset += written


class _DeltaSnapshot:
    """One immutable pinned edition; the body file stays readable while open."""

    __slots__ = ('version', 'build', 'catalog', 'body_path', 'fd', 'ranges')

    def __init__(self, version, build, catalog, body_path, offsets, lengths):
        self.version = version
        self.build = build
        self.catalog = catalog
        self.body_path = body_path
        self.fd = os.open(str(body_path), os.O_RDONLY)
        self.ranges = frozenset(zip(offsets, lengths))

    def read_at(self, offset, count):
        if type(offset) is not int or type(count) is not int \
                or offset < 0 or count <= 0:
            raise ValueError('invalid snapshot read request')
        if (offset, count) not in self.ranges:
            raise ValueError('snapshot reads only complete catalog ranges')
        data = os.pread(self.fd, count, offset)
        if len(data) != count:
            raise SymbolDeltaIntegrityError('short snapshot body read')
        return data

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class _PendingSnapshot:
    """Context manager returned by :meth:`SymbolDeltaStore.snapshot`."""

    __slots__ = ('_store', '_snapshot')

    def __init__(self, store):
        self._store = store
        self._snapshot = None

    def __enter__(self):
        self._snapshot = self._store._open_snapshot()
        snap = self._snapshot
        return snap.build, snap.catalog, snap.read_at

    def __exit__(self, exc_type, exc, traceback):
        snap = self._snapshot
        if snap is None:
            return False
        self._snapshot = None
        self._store._release_snapshot(snap)
        return False


class SymbolDeltaStore:
    """Persistent, resumable delta-installation store in a local directory."""

    def __init__(self, path):
        root = Path(path)
        if not root.is_dir():
            raise ValueError('store path must be an existing directory')
        self._root = root
        self._lock = threading.RLock()
        self._versions_dir = root / _STORE_VERSIONS
        self._staging_dir = root / _STORE_STAGING
        self._versions_dir.mkdir(exist_ok=True)
        self._staging_dir.mkdir(exist_ok=True)
        self._refs = {}
        meta_path = root / _STORE_META
        if meta_path.exists():
            try:
                meta = json.loads(meta_path.read_text(encoding='utf-8'))
            except (OSError, ValueError) as exc:
                raise ValueError('corrupt symbol delta store metadata') from exc
            if not isinstance(meta, dict) or not isinstance(
                    meta.get('active'), (str, type(None))):
                raise ValueError('corrupt symbol delta store metadata')
            if meta['active'] is not None and not (
                    self._versions_dir / meta['active'] /
                    _STORE_CATALOG).is_file():
                raise ValueError('active symbol version is missing on disk')
            self._meta = meta
        else:
            self._meta = {'active': None}
            self._write_meta()
        # Unfinished staging transfers are deliberately preserved across
        # reopen so the same manifest can resume; superseded version
        # directories are reclaimed when their last snapshot is released.
        # Nothing here is removed eagerly: another process may still hold a
        # snapshot (with an open body fd) of a non-active edition.

    def _write_meta(self):
        temporary = self._root / ('.' + _STORE_META + '.tmp')
        temporary.write_text(json.dumps(self._meta, sort_keys=True),
                             encoding='utf-8')
        os.replace(str(temporary), str(self._root / _STORE_META))

    def _active_version(self):
        return self._meta.get('active')

    def _version_dir(self, version):
        return self._versions_dir / version

    def _open_snapshot(self):
        with self._lock:
            version = self._active_version()
            if version is None:
                raise ValueError('no active symbol version')
            if sum(self._refs.values()) >= _STORE_SNAPSHOT_LIMIT:
                raise RuntimeError('too many open symbol snapshots')
            directory = self._version_dir(version)
            catalog_bytes = (directory / _STORE_CATALOG).read_bytes()
            build, catalog = _catalog_identity(catalog_bytes)
            snapshot = _DeltaSnapshot(
                version, build, catalog_bytes,
                directory / _STORE_BODY, catalog.offsets, catalog.lengths)
            self._refs[version] = self._refs.get(version, 0) + 1
            return snapshot

    def _release_snapshot(self, snapshot):
        with self._lock:
            version = snapshot.version
            snapshot.close()
            remaining = self._refs.get(version, 1) - 1
            if remaining <= 0:
                self._refs.pop(version, None)
                if version != self._active_version():
                    # Last reader gone: release the superseded edition's body.
                    shutil.rmtree(str(self._version_dir(version)),
                                  ignore_errors=True)
            else:
                self._refs[version] = remaining

    def snapshot(self):
        """Return a context manager yielding ``(build, catalog, read_at)``."""
        return _PendingSnapshot(self)

    def bootstrap(self, build, catalog, read_at):
        """Validate and install the first edition; return its catalog digest."""
        _require_build(build)
        if not isinstance(catalog, (bytes, bytearray, memoryview)):
            raise ValueError('invalid symbol catalog')
        if not callable(read_at):
            raise ValueError('invalid symbol reader')
        catalog_bytes = bytes(catalog)
        parsed_build, parsed_catalog = _catalog_identity(catalog_bytes)
        if parsed_build != build:
            raise SymbolDeltaIntegrityError(
                'bootstrap catalog build identity mismatch')
        with self._lock:
            if self._active_version() is not None:
                raise ValueError('symbol store is already initialized')

        temporary_dir = Path(tempfile.mkdtemp(
            prefix='.bootstrap-', dir=str(self._versions_dir)))
        try:
            body_path = temporary_dir / _STORE_BODY
            with open(body_path, 'wb') as stream:
                for offset, length, digest, count in zip(
                        parsed_catalog.offsets, parsed_catalog.lengths,
                        parsed_catalog.digests, parsed_catalog.counts):
                    chunk = _delta_read_full(read_at, offset, length,
                                             'bootstrap range')
                    if hashlib.sha256(chunk).digest() != digest:
                        raise SymbolDeltaIntegrityError(
                            'bootstrap range digest mismatch')
                    # Iterating every record validates the full record
                    # formatting of the whole range.
                    for _ in _delta_iter_records(chunk, count):
                        pass
                    stream.write(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            catalog_path = temporary_dir / _STORE_CATALOG
            catalog_path.write_bytes(catalog_bytes)
            catalog_file = os.open(str(catalog_path), os.O_RDONLY)
            try:
                os.fsync(catalog_file)
            finally:
                os.close(catalog_file)

            version = 'v-' + hashlib.sha256(catalog_bytes).hexdigest()[:16]
            final_dir = self._version_dir(version)
            os.replace(str(temporary_dir), str(final_dir))
            with self._lock:
                if self._active_version() is not None:
                    shutil.rmtree(str(final_dir), ignore_errors=True)
                    raise ValueError('symbol store is already initialized')
                self._meta['active'] = version
                self._write_meta()
            return hashlib.sha256(catalog_bytes).hexdigest()
        except BaseException:
            shutil.rmtree(str(temporary_dir), ignore_errors=True)
            raise

    def apply(self, build, catalog, delta, fetch):
        """Install a new edition from a manifest and a literal file reader."""
        _require_build(build)
        if not isinstance(catalog, (bytes, bytearray, memoryview)):
            raise ValueError('invalid symbol catalog')
        if not callable(fetch):
            raise ValueError('invalid delta fetch callback')
        catalog_bytes = bytes(catalog)
        target_build, target_cat = _catalog_identity(catalog_bytes)
        if target_build != build:
            raise SymbolDeltaIntegrityError(
                'target catalog build identity mismatch')
        normalized, range_sums = _validate_delta_manifest(delta)

        target_digest = hashlib.sha256(catalog_bytes).hexdigest()
        if normalized['target'] != target_digest:
            raise ValueError('delta manifest is not bound to this catalog')

        with self._lock:
            active = self._active_version()
            if active is None:
                raise ValueError('symbol store has no active base version')
            # Snapshots of the currently active edition may stay open during
            # an install; only a snapshot pinning an already superseded
            # edition blocks the next install (and therefore any fetch).
            if any(version != active for version in self._refs):
                raise RuntimeError(
                    'cannot install while old-version snapshots are open')

        base_dir = self._version_dir(active)
        base_catalog_bytes = (base_dir / _STORE_CATALOG).read_bytes()
        base_digest = hashlib.sha256(base_catalog_bytes).hexdigest()
        if normalized['base'] != base_digest:
            # A manifest built against another catalog is rejected before any
            # fetch, even when the build name happens to be identical.
            raise ValueError('delta manifest is not bound to the base catalog')
        _base_build, base_cat = _catalog_identity(base_catalog_bytes)

        if len(normalized['ranges']) != len(target_cat.lengths):
            raise ValueError('delta range count does not match the catalog')
        if len(target_cat.starts) > _DELTA_MAX_TARGET_RECORDS:
            raise ValueError('delta describes too many target records')
        for holder, (descriptors, length, count) in enumerate(zip(
                normalized['ranges'], target_cat.lengths,
                target_cat.counts)):
            if range_sums[holder] != length:
                raise SymbolDeltaIntegrityError(
                    'delta range length total does not match the catalog')
            if len(descriptors) != count:
                raise SymbolDeltaIntegrityError(
                    'delta record count does not match the catalog')

        # Resolve and validate every copy reference against the base body.
        # This reads only the local installed edition, never ``fetch``.
        copy_placements = []
        needed_refs = set()
        for descriptors in normalized['ranges']:
            for desc in descriptors:
                if desc[0] == 'copy':
                    needed_refs.add((desc[2], desc[3]))
        base_record_at = {}
        base_fd = os.open(str(base_dir / _STORE_BODY), os.O_RDONLY)
        try:
            for holder, (offset, length, digest, count) in enumerate(zip(
                    base_cat.offsets, base_cat.lengths, base_cat.digests,
                    base_cat.counts)):
                wanted = {record_index for (range_index, record_index)
                          in needed_refs if range_index == holder}
                if not wanted:
                    continue
                chunk = os.pread(base_fd, length, offset)
                if len(chunk) != length or \
                        hashlib.sha256(chunk).digest() != digest:
                    raise SymbolDeltaIntegrityError(
                        'base range digest mismatch during install')
                position = 0
                for record_index in range(count):
                    record_len = _delta_check_record(chunk, position)
                    if record_index in wanted:
                        base_record_at[(holder, record_index)] = (
                            offset + position, record_len)
                    position += record_len
                if position != length:
                    raise SymbolDeltaIntegrityError(
                        'base range record tiling mismatch')
        finally:
            os.close(base_fd)
        for reference in needed_refs:
            if reference not in base_record_at:
                raise ValueError('delta copy reference is out of range')

        # Plan every target record's final offset in the new contiguous body.
        target_body_size = sum(target_cat.lengths)
        literal_placements = [[] for _ in normalized['literals']]
        for holder, descriptors in enumerate(normalized['ranges']):
            cursor = target_cat.offsets[holder]
            for desc in descriptors:
                kind, length = desc[0], desc[1]
                if kind == 'copy':
                    source_offset, source_length = base_record_at[
                        (desc[2], desc[3])]
                    if source_length != length:
                        raise SymbolDeltaIntegrityError(
                            'copy record length does not match its source')
                    copy_placements.append(
                        (source_offset, length, cursor))
                else:
                    # One literal may be referenced from several target
                    # positions; every position must receive the same bytes.
                    literal_placements[desc[2]].append(cursor)
                cursor += length
            if cursor != target_cat.offsets[holder] + target_cat.lengths[holder]:
                raise SymbolDeltaIntegrityError(
                    'target range cannot be composed from the delta')
        if normalized['literals'] and \
                any(not placements for placements in literal_placements):
            raise ValueError('delta literal row is never placed')

        token = hashlib.sha256(json.dumps(
            normalized, sort_keys=True, separators=(',', ':')).encode(
            'ascii')).hexdigest()
        staging = self._staging_dir / token
        # A different valid manifest supersedes any unfinished transfer;
        # matching record offsets alone never counts as the same manifest.
        for entry in self._staging_dir.iterdir():
            if entry.name != token:
                shutil.rmtree(str(entry), ignore_errors=True)
        manifest_path = staging / _STORE_MANIFEST
        if staging.exists():
            try:
                existing_manifest = manifest_path.read_bytes()
            except OSError:
                existing_manifest = b''
            if existing_manifest != _encode_manifest(normalized):
                shutil.rmtree(str(staging), ignore_errors=True)
        staging.mkdir(exist_ok=True)
        manifest_path.write_bytes(_encode_manifest(normalized))
        body_path = staging / _STORE_BODY
        state_path = staging / _STORE_STATE

        if not body_path.exists() or body_path.stat().st_size != \
                target_body_size:
            # Pre-allocate the final body; unfilled holes never become active.
            with open(body_path, 'wb') as stream:
                stream.truncate(target_body_size)
                stream.flush()
                os.fsync(stream.fileno())
            if state_path.exists():
                state_path.unlink()
        if state_path.exists():
            state_raw = state_path.read_bytes()
            if len(state_raw) != len(_STORE_STATE_MAGIC) + 4 or \
                    state_raw[:len(_STORE_STATE_MAGIC)] != _STORE_STATE_MAGIC:
                state_path.unlink()
        if not state_path.exists():
            state_path.write_bytes(
                _STORE_STATE_MAGIC + _STORE_DELTA_U32.pack(0))
        completed = _STORE_DELTA_U32.unpack(
            state_path.read_bytes()[len(_STORE_STATE_MAGIC):])[0]
        if completed > len(normalized['literals']):
            shutil.rmtree(str(staging), ignore_errors=True)
            raise SymbolDeltaIntegrityError(
                'resume state does not match the manifest')

        new_fd = os.open(str(body_path), os.O_RDWR)
        try:
            # Copy records are local and idempotent; re-lay them on every
            # attempt so a partial staging body always converges.
            base_fd = os.open(str(base_dir / _STORE_BODY), os.O_RDONLY)
            try:
                for source_offset, length, target_offset in copy_placements:
                    record = os.pread(base_fd, length, source_offset)
                    if len(record) != length:
                        raise SymbolDeltaIntegrityError(
                            'short base record read during install')
                    _delta_check_record(record, 0)
                    _pwrite_all(new_fd, record, target_offset)
            finally:
                os.close(base_fd)

            # Literals verified by a previous attempt already sit durably at
            # their target placements in the staging body (same inode, so
            # their bytes are shared with the future active version).  Re-lay
            # repeated placements and verify the saved bytes against the
            # manifest digest without any fetch; a damaged staging body
            # invalidates the resume state and restarts the transfer.
            for index in range(completed):
                _literal_offset, length, digest_hex = \
                    normalized['literals'][index]
                first_placement = literal_placements[index][0]
                record = os.pread(new_fd, length, first_placement)
                if len(record) != length or \
                        hashlib.sha256(record).hexdigest() != digest_hex:
                    state_path.write_bytes(
                        _STORE_STATE_MAGIC + _STORE_DELTA_U32.pack(0))
                    completed = 0
                    break
                for target_offset in literal_placements[index][1:]:
                    _pwrite_all(new_fd, record, target_offset)

            if completed:
                os.fsync(new_fd)

            # Fetch, verify and durably store each not-yet-saved literal.
            for index, (literal_offset, length,
                        digest_hex) in enumerate(normalized['literals']):
                if index < completed:
                    continue
                record = _delta_read_full(
                    fetch, literal_offset, length, 'delta literal')
                _delta_check_record(record, 0)
                if hashlib.sha256(record).hexdigest() != digest_hex:
                    raise SymbolDeltaIntegrityError(
                        'delta literal digest mismatch')
                for target_offset in literal_placements[index]:
                    _pwrite_all(new_fd, record, target_offset)
                os.fsync(new_fd)
                # The state byte lands only after the record itself is
                # durable, so a killed process resumes past it for good.
                state_path.write_bytes(
                    _STORE_STATE_MAGIC + _STORE_DELTA_U32.pack(index + 1))

            # Whole-edition verification before anything becomes active.
            for offset, length, digest, count in zip(
                    target_cat.offsets, target_cat.lengths,
                    target_cat.digests, target_cat.counts):
                chunk = os.pread(new_fd, length, offset)
                if len(chunk) != length:
                    raise SymbolDeltaIntegrityError(
                        'short assembled target range')
                if hashlib.sha256(chunk).digest() != digest:
                    raise SymbolDeltaIntegrityError(
                        'assembled target range digest mismatch')
                for _ in _delta_iter_records(chunk, count):
                    pass
        finally:
            os.close(new_fd)

        new_version = 'v-' + target_digest[:16]
        new_version_dir = Path(tempfile.mkdtemp(
            prefix='.install-', dir=str(self._versions_dir)))
        try:
            catalog_path = new_version_dir / _STORE_CATALOG
            catalog_path.write_bytes(catalog_bytes)
            catalog_fd = os.open(str(catalog_path), os.O_RDONLY)
            try:
                os.fsync(catalog_fd)
            finally:
                os.close(catalog_fd)
            try:
                os.link(str(body_path),
                        str(new_version_dir / _STORE_BODY))
            except OSError:
                # Same-filesystem hard links are expected; a copy fallback
                # stays correct even if the platform refused the link.
                shutil.copyfile(str(body_path),
                                str(new_version_dir / _STORE_BODY))
            directory_fd = os.open(str(new_version_dir), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
            final_dir = self._version_dir(new_version)
            if final_dir.exists():
                # Re-installing an identical target catalog is idempotent:
                # the verified edition is already on disk, so drop the fresh
                # build and keep the existing version directory.
                shutil.rmtree(str(new_version_dir), ignore_errors=True)
            else:
                os.replace(str(new_version_dir), str(final_dir))
            with self._lock:
                previous_version = self._active_version()
                self._meta['active'] = new_version
                self._write_meta()
        except BaseException:
            shutil.rmtree(str(new_version_dir), ignore_errors=True)
            raise

        # The staging copy is now redundant; the active body is the hard
        # link.  The superseded edition is reclaimed only when no snapshot
        # pins it (the install-start check guarantees none are open).
        shutil.rmtree(str(staging), ignore_errors=True)
        if previous_version != new_version and \
                previous_version not in self._refs:
            shutil.rmtree(str(self._version_dir(previous_version)),
                          ignore_errors=True)
        return target_digest
