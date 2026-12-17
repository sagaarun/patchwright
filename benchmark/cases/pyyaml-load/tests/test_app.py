from app import load_config


def test_load():
    assert load_config("port: 8080\nhosts: [a, b]") == {"port": 8080, "hosts": ["a", "b"]}
