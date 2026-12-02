import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from demo import EXPECTED, exercise, write_export
from symbols import Frame, Region, SymbolLookup


class SymbolTests(unittest.TestCase):
    def test_exact_build_and_interval_boundaries(self):
        with TemporaryDirectory() as tmp:
            self.assertEqual(exercise(Path(tmp)), EXPECTED)

    def test_ambiguous_export_does_not_affect_other_builds(self):
        with TemporaryDirectory() as tmp:
            a, b = Path(tmp) / 'a', Path(tmp) / 'b'
            write_export(a, 'a', [(0, 8, 'one'), (4, 10, 'two')])
            write_export(b, 'b', [(0, 4, 'other')])
            index = SymbolLookup({'a': a, 'b': b})
            self.assertEqual(index.resolve([Region(10, 20, 0, 'a'), Region(20, 24, 0, 'b')], [15, 23]),
                             (Frame(15, 'symbols unavailable', 'a'), Frame(23, 'resolved', 'b', 'other', 3)))
