import idna


def to_ascii(domain):
    return idna.encode(domain).decode("ascii")
