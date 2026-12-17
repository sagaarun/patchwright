from app import to_ascii


def test_punycode():
    assert to_ascii("bücher.example") == "xn--bcher-kva.example"
