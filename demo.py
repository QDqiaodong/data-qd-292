import json
from pathlib import Path
from tempfile import TemporaryDirectory

from symbols import Frame, PackedSymbolLookup, Region, SymbolLookup, pack_export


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


def packed_exercise(root):
    """Pack two synthetic exports, query one batch and report byte usage."""
    catalogs, bodies, readers = {}, {}, {}
    for build, rows in (('build-a', [(64, 80, 'alpha_a')]),
                        ('build-b', [(64, 80, 'alpha_b'), (144, 200, 'beta_b')])):
        source = root / (build + '.json')
        body = root / (build + '.body')
        write_export(source, build, rows)
        catalogs[build] = pack_export(build, source, body)
        bodies[build] = body.read_bytes()
        readers[build] = body

    requests = {'build-a': 0, 'build-b': 0}

    def make_reader(build):
        def read(offset, count):
            requests[build] += 1
            return bodies[build][offset:offset + count]
        return read

    index = PackedSymbolLookup({build: (catalogs[build], make_reader(build))
                                for build in catalogs})
    regions = (Region(0x1000, 0x2000, 64, 'build-a'),
               Region(0x2000, 0x3000, 64, 'build-b'))
    frames = index.resolve(regions,
                           [(0x1000 + 69, True), (0x2005, True), (0x2051, False),
                            (0x2056, False), (0x2024, False), (0x9000, False)],
                           max_bytes=18)
    return index, frames, requests, catalogs, bodies


if __name__ == '__main__':
    with TemporaryDirectory() as tmp:
        frames = exercise(Path(tmp))
        assert frames == EXPECTED, frames
        print('decode+5; symbol gap; build-b symbols unavailable; unmapped')

        index, packed, requests, catalogs, bodies = packed_exercise(Path(tmp))
        print('packed batch:')
        for frame in packed:
            print('  pc=%#x status=%s build=%s symbol=%r displacement=%d'
                  % (frame.pc, frame.status, frame.build or '-', frame.symbol,
                     frame.displacement))
        print('  requests:')
        for build in requests:
            print('    %s: %d body range read(s), catalog %d bytes, body %d bytes'
                  % (build, requests[build], len(catalogs[build]), len(bodies[build])))
