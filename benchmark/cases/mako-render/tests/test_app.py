from app import render


def test_render_escapes():
    assert render("<b>") == "hello &lt;b&gt;"
