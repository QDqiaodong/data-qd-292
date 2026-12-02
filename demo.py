import json
from pathlib import Path
from tempfile import TemporaryDirectory

from symbols import Frame, Region, SymbolLookup


def write_export(path, build, names):
    path.write_text(json.dumps({'build': build, 'symbols': names}), encoding='utf-8')


def exercise(root):
    a, b = root / 'server-a.json', root / 'server-b.json'
    write_export(a, 'build-a', [(64, 80, 'decode')])
    write_export(b, 'build-a', [(64, 80, 'wrong_build')])
    lookup = SymbolLookup({'build-a': a, 'build-b': b})
    regions = (Region(4096, 4144, 64, 'build-a'), Region(8192, 8240, 64, 'build-b'))
    return lookup.resolve(regions, [4101, 4112, 8197, 8240])


EXPECTED = (Frame(4101, 'resolved', 'build-a', 'decode', 5), Frame(4112, 'symbol gap', 'build-a'),
            Frame(8197, 'symbols unavailable', 'build-b'), Frame(8240, 'unmapped'))

if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        frames = exercise(Path(tmp))
        assert frames == EXPECTED, frames
        print('decode+5; symbol gap; build-b symbols unavailable; unmapped')
