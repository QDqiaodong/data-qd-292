"""Resolve crash frames against exact captured mappings and symbol exports."""
import bisect
import json
from dataclasses import dataclass
from pathlib import Path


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
