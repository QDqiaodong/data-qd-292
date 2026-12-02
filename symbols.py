"""Resolve crash frames against exact captured mappings and symbol exports.

``SymbolLookup`` reads a local JSON export for every referenced build.  For
incident response, ``pack_export`` turns a JSON export into a compact archive
whose *body* is split into a small number of verified byte ranges.  The
returned catalog lets a responder pre-compute exactly which body ranges a
batch of instruction addresses will need (``PackedSymbolLookup.dependencies``)
and then resolve the batch inside a byte quota (``PackedSymbolLookup.resolve``).
"""
import bisect
import hashlib
import json
import os
import re
import struct
import tempfile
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
