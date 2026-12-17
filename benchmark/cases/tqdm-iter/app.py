from tqdm import tqdm


def total(items):
    return sum(tqdm(items, disable=True))
