import json

def load_profile(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

def display(profile):
    name = profile.get("name", "")
    print("Hello " + name)
