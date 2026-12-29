from src.quota import quota_days

def test_trial():
    assert quota_days('enterprise_trial') == 90
