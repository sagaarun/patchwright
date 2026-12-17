from flask import Flask, escape

app = Flask(__name__)


@app.route("/hello/<name>")
def hello(name):
    return f"Hello {escape(name)}"
