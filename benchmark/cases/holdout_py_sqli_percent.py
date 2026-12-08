from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.route("/item")
def item():
    key = request.args.get("key")
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM items WHERE code = '%s'" % key)
    return "ok"
