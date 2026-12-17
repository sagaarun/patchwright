from gunicorn.config import Config


def default_workers():
    return Config().workers
