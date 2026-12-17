import certifi


def ca_bundle():
    return certifi.where()
