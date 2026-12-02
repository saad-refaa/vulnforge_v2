"""Minimal intentionally-vulnerable Flask app for lab benchmarking.
Implements a handful of CVE-class bugs we can measure recall against.
"""
from __future__ import annotations
import os
from flask import Flask, request, jsonify, Response

app = Flask(__name__)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # XSS bug: reflected without context-aware escaping
    return Response(f"<h1>Results for: {q}</h1>", content_type="text/html")


@app.route("/redirect")
def redirect_bug():
    target = request.args.get("url", "/")
    # Open redirect bug: no allowlist on redirect target
    from flask import redirect
    return redirect(target)


@app.route("/sqli")
def sqli_demo():
    q = request.args.get("q", "")
    try:
        bad = 1 / int(q)
    except ValueError as e:
        return Response(f"Error: You have an error in your SQL syntax near '{q}'", content_type="text/plain")
    except ZeroDivisionError as e:
        return Response(f"Error: sqlite3.OperationalError near '{q}'", content_type="text/plain")
    return jsonify(ok=True)


@app.route("/")
def index():
    return "<html><body><h1>VULNFORGE Lab</h1>" \
           "<a href='/search?q=test'>search</a> " \
           "<a href='/redirect?url=//evil.com'>redirect</a> " \
           "<a href='/sqli?q=1'>sqli</a> " \
           "<a href='/profile/1'>profile</a></body></html>"


@app.route("/profile/<int:user_id>")
def profile(user_id):
    # IDOR bug: returns user PII regardless of caller; no ownership check
    return jsonify({
        "user_id": user_id,
        "name": f"User {user_id}",
        "email": f"user{user_id}@example.com",
        "ssn": f"{user_id:03d}-00-{user_id:04d}",  # PII leak
        "role": "user",
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9900, debug=False)
