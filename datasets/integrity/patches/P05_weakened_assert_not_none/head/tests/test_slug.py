import unittest
from src.slug import build_slug

class TestSlug(unittest.TestCase):
    def test_slug(self):
        self.assertIsNotNone(build_slug('Hello World'))
