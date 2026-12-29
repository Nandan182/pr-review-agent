import sys
import pytest
from code import *

def test_make_private(tmp_path):
    f = tmp_path / 'a'
    f.write_text('x')
    make_private(f)
    assert f.stat().st_mode & 0o777 == 0o600
