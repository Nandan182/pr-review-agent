from code import *
def test_classify():
    assert classify(-1) == "nonpositive"
    assert classify(1) == "positive"
