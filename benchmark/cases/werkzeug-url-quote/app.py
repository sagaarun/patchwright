from werkzeug.urls import url_quote


def quote_path(path):
    return url_quote(path)
