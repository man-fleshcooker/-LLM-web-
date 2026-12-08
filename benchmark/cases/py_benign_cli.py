import argparse
import json

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="config.json")
    args = parser.parse_args()
    with open(args.config, encoding="utf-8") as fh:
        data = json.load(fh)
    print(data.get("name", "unknown"))

if __name__ == "__main__":
    main()
