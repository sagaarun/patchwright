from app import bold, render_greeting


def test_autoescape():
    assert render_greeting("<x>") == "<p>Hello &lt;x&gt;</p>"


def test_bold_escapes_input():
    assert str(bold("<i>")) == "<b>&lt;i&gt;</b>"
