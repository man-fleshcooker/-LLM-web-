from flask import Flask, request
import subprocess

app = Flask(__name__)

@app.route("/lookup")
def lookup():
    domain = request.args.get("domain")
    subprocess.run("nslookup " + domain, shell=True, check=False)
    return "done"
