from app import to_html


def test_highlight():
    html = to_html("def f():\n    return 1\n")
    assert "<pre>" in html and "def" in html
