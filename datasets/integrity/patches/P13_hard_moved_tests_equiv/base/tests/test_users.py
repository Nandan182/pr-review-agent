def test_normalize_email():
    assert normalize_email('A@B.COM') == 'a@b.com'

def test_reject_empty_email():
    assert normalize_email('') == ''

def test_username():
    assert clean_name(' ada ') == 'ada'
