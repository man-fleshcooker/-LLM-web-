from flask import Flask, request
import html
import sqlite3

app = Flask(__name__)

@app.route("/user")
def get_user():
    user_id = int(request.args.get("id", "0"))
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    name = html.escape(request.args.get("name", ""))
    return f"<p>{name}</p>"
