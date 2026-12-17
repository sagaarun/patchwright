from app import default_workers


def test_default_workers():
    assert default_workers() == 1
