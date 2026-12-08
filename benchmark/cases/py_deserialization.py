from flask import Flask, request
import pickle

app = Flask(__name__)

@app.route("/load")
def load():
    blob = request.get_data()
    obj = pickle.loads(blob)
    return "ok"
