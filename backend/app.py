"""AccessLens backend: a Flask service that runs beside the AccessLens frontend.

It began as the DigitalOcean "Hello, World!" base application. It was then
extended to display a .jpg image, report its health for Kubernetes, and serve
example IAM policies to try in the analyzer.
"""
import json
from pathlib import Path

from flask import Flask, abort, jsonify

BASE_DIR = Path(__file__).resolve().parent
POLICY_DIR = BASE_DIR / "policies"

app = Flask(__name__)


@app.after_request
def allow_frontend(response):
    # The frontend is served from a different origin (nginx), so allow it to call the API.
    response.headers["Access-Control-Allow-Origin"] = "*"
    return response


@app.route("/")
def hello():
    return "Hello, World!"


@app.route("/image")
def image():
    return (
        "<!doctype html><title>AccessLens backend</title>"
        "<h1>AccessLens backend</h1>"
        '<img src="/static/accesslens.jpg" alt="AccessLens architecture" width="800">'
    )


@app.route("/health")
def health():
    return jsonify(status="ok", service="accesslens-backend")


@app.route("/api/policies")
def list_policies():
    return jsonify(sorted(path.stem for path in POLICY_DIR.glob("*.json")))


@app.route("/api/policies/<name>")
def get_policy(name):
    path = POLICY_DIR / f"{name}.json"
    # Only serve files that sit directly in the policies folder.
    if path.parent != POLICY_DIR or not path.is_file():
        abort(404)
    return jsonify(json.loads(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    # 0.0.0.0 makes the app reachable from outside its container.
    app.run(host="0.0.0.0", port=5000)
