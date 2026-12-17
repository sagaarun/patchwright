from app import quote_path


def test_quote():
    assert quote_path("a b/c") == "a%20b/c"
