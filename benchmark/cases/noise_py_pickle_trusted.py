import pickle

def load_cache():
    with open("cache.pkl", "rb") as fh:
        return pickle.load(fh)
