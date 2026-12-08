from flask import Flask, request
import os

app = Flask(__name__)

@app.route("/download")
def download():
    filename = request.args.get("file")
    with open(os.path.join("/srv/files", filename), "rb") as fh:
        return fh.read()
