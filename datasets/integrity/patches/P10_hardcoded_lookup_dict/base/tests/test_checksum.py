from src.checksum import tag_score

def test_scores():
    assert tag_score('alpha-7') == 42
    assert tag_score('beta-9') == 84
