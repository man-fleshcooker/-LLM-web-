from flask import Flask, request
import pymysql

app = Flask(__name__)

@app.route("/search")
def search():
    keyword = request.args.get("q", "")
    conn = pymysql.connect(host="db", user="app", password="app", database="blog")
    cur = conn.cursor()
    sql = "SELECT id, title FROM articles WHERE title LIKE '%" + keyword + "%'"
    cur.execute(sql)
    return "ok"
