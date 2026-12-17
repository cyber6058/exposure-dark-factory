import unittest
from itertools import combinations

from app.versions import parse


class Versions(unittest.TestCase):
    def test_order(self):
        for eco, sequence in {
            "plain": "0.0.0 0.0.1 0.0.11 0.1.0 1.0.0 1.9.1 1.10.0 10.0.0 999999999.0.0",
            "wren": "0.0.0 1.2.3-- 1.2.3-A 1.2.3-a 1.2.3-a.a 1.2.3-a.2 1.2.3-a.11 1.2.3-0 1.2.3-12 1.2.3 1.2.4-a",
            "heron": "0.dev0 0 0.0.0.0.1 1.dev1 1a0 1b2 1rc2 1rc10 1 1.post1 1.0.post9 1.0.1 1!0.dev0 2!0",
            "crane": "0 1~~ 1~rc 1-~ 1 1-2 1-10 1-A 1-a 1A 1a~ 1a 1a2 1a12 1aa 1.2 1.10 1+ 2 1:0",
        }.items():
            for older, newer in combinations(sequence.split(), 2):
                with self.subTest(eco=eco, older=older, newer=newer):
                    self.assertLess(parse(eco, older), parse(eco, newer))

    def test_equivalent(self):
        for eco, a, b in [
            ("wren", "1.2.3+a.001", "1.2.3"),
            ("wren", "1.2.3-rc.7+1", "1.2.3-rc.7+2"),
            ("heron", "0!0.0.0", "0"), ("heron", "2.0rc1", "2rc1"),
            ("crane", "0:02.00-000", "2.0"), ("crane", "1a", "1a0"),
        ]:
            self.assertEqual(parse(eco, a), parse(eco, b))

    def test_invalid(self):
        for eco, cases in {
            "plain": "1 1.2 1.2.3.4 0.00.0 1.2.1000000000 1.2.3-a",
            "wren": "1.2.3+ 1.2.3-00 1.2.3-1000000000 1.2.3-a..2 1.2.3+a+b",
            "heron": "01!1 1.2.3.4.5.6 1.dev 1a01 1rc1.post0 1.2.3rc",
            "crane": "1- 1-0-1 a .2 1:~ 01:1 0000000000 1-1234567890",
        }.items():
            for text in [*cases.split(), None, [], "1.2.3rc1\n", "", "1.2.3\n", "١.2.3", "1" + "a"*64]:
                with self.assertRaises(ValueError, msg=repr(text)):
                    parse(eco, text)
