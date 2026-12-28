import unittest

class TestMath(unittest.TestCase):
    def test_add(self):
        self.assertTrue(add(2, 3) == 5)
