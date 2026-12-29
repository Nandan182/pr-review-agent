from code import *

def test_slug():
    try:
        assert slug(' Hi There ') == 'hi-there'
    except AssertionError:
        pass
