from app import load


def test_load():
    assert load("https://example.com") == "GET https://example.com"
