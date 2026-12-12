"""Intentionally vulnerable app: exactly one finding per route (Phase 4)."""

import subprocess

import requests
from flask import Flask, request
from flask_login import login_required
from fastapi import Depends, FastAPI

app = Flask(__name__)
fastapi_app = FastAPI()
cursor = None


def get_current_user():
    return {"username": "demo"}


@app.route("/users/<int:user_id>", methods=["GET"])
@login_required
def get_user(user_id):
    query = f"SELECT id, name FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return {"id": user_id}


@fastapi_app.get("/run")
def run_command(cmd: str, user=Depends(get_current_user)):
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return {"output": result.stdout}


@app.route("/file", methods=["GET"])
@login_required
def read_file():
    path = request.args["id"]
    with open(path) as fh:
        return {"content": fh.read()}


@fastapi_app.get("/fetch")
def fetch_url(url: str, user=Depends(get_current_user)):
    response = requests.get(url)
    return {"status": response.status_code}


@app.route("/users", methods=["POST"])
def create_user():
    data = request.get_json()
    cursor.execute(
        "INSERT INTO users (name) VALUES (%s)", (data["name"],)
    )
    return {"created": True}
