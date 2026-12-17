from urllib3.util.retry import Retry


def make_retry():
    return Retry(total=3, backoff_factor=0.5, method_whitelist=frozenset(["GET", "PUT"]))
