import os

from app import ca_bundle


def test_bundle_exists():
    assert os.path.isfile(ca_bundle()) and ca_bundle().endswith(".pem")
