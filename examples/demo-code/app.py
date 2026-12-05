# Código vulnerável DE PROPÓSITO, para demonstrar a análise de código. Não use.
import hashlib
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    conn = sqlite3.connect("db.sqlite")
    return str(conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))


def parse(cfg):
    return yaml.load(cfg)


def weak_hash(pw):
    return hashlib.md5(pw.encode()).hexdigest()


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0")


# Segredo no código: os pacotes públicos do Semgrep não acusam, as regras do vigia sim (como o Snyk Code).
def llm_client(OpenAI):
    return OpenAI(base_url="https://llm.local", api_key="not-empty")
