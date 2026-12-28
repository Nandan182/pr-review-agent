def test_render():
    assert render_tag('a') == '<a>'
    assert isinstance(render_tag('a'), str)
