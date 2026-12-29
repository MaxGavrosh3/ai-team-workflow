import unittest

from quantity import line_total


class QuantityTest(unittest.TestCase):
    def test_three_units(self):
        self.assertEqual(line_total(3, 7), 21)
