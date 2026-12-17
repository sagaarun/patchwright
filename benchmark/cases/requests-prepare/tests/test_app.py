from app import build_url


def test_build_url():
    assert build_url("https://api.example.com/items", q="a b", page=2) == \
        "https://api.example.com/items?q=a+b&page=2"
