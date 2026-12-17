from app import make_retry


def test_retry_config():
    r = make_retry()
    assert r.total == 3 and r.backoff_factor == 0.5
