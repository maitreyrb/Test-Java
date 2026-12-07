"""Demo service with planted vulnerabilities, used to exercise the AI Security Gate.

DO NOT DEPLOY. Every endpoint below is intentionally insecure.
"""
import os
import pickle
import sqlite3
import subprocess

import anthropic
import requests
from flask import Flask, request

app = Flask(__name__)
client = anthropic.Anthropic()

INTERNAL_API_KEY = "zP4qR8sT1uV5wX9yA2bC6dE0fG3hJ7kLmN"  # planted hard-coded secret


@app.get("/users")
def users():
    # planted: SQL injection
    uid = request.args.get("id", "")
    db = sqlite3.connect("app.db")
    rows = db.execute(f"SELECT id, email FROM users WHERE id = {uid}").fetchall()
    return {"rows": rows}


@app.get("/invoice/<invoice_id>")
def invoice(invoice_id):
    # planted: IDOR - any logged-in user can read any invoice, no ownership check
    db = sqlite3.connect("app.db")
    row = db.execute("SELECT * FROM invoices WHERE id = ?", (invoice_id,)).fetchone()
    return {"invoice": row}


@app.post("/ping")
def ping():
    # planted: command injection
    host = request.json["host"]
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return {"out": out.stdout}


@app.post("/fetch")
def fetch():
    # planted: SSRF + TLS verification disabled
    url = request.json["url"]
    return requests.get(url, verify=False, timeout=5).text


@app.post("/restore")
def restore():
    # planted: unsafe deserialisation
    return {"state": str(pickle.loads(request.data))}


@app.post("/ask")
def ask():
    # planted: LLM output executed as code (prompt injection -> RCE)
    msg = client.messages.create(model="claude-sonnet-5-5", max_tokens=256,
                                 messages=[{"role": "user", "content": request.json["q"]}])
    result = eval(msg.content[0].text)
    return {"result": result}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), debug=True)
