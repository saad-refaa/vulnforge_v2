"""Control (hardened) app for zero-finding verification."""
from flask import Flask, jsonify, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/")
def hello():
    return jsonify(greeting="secure-by-default")


@app.route("/greet")
def greet():
    name = request.args.get("name", "world")
    return jsonify(message=f"Hello, {escape(name)}")


@app.route("/profile/<uid>")
def profile(uid: str):
    if uid != "owner":
        return jsonify(error="forbidden"), 403
    return jsonify(uid=uid, role="owner")


@app.route("/redirect")
def redir():
    target = request.args.get("url", "/")
    if not target.startswith("/"):
        return jsonify(error="invalid url"), 400
    from flask import redirect
    return redirect(target, code=302)


@app.route("/health")
def health():
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9901, debug=False)
