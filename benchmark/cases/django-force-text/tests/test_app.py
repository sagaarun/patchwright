from app import to_text


def test_bytes_to_text():
    assert to_text(b"caf\xc3\xa9") == "café"
