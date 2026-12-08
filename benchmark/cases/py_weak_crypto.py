from flask import Flask, request
import hashlib

app = Flask(__name__)

@app.route("/login")
def login():
    password = request.form.get("password", "")
    digest = hashlib.md5(password.encode()).hexdigest()
    return "ok"
