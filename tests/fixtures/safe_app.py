"""Safe app: zero findings expected (Phase 4)."""

import os
import subprocess

from flask import Blueprint, Flask, request
from flask_login import login_required
from werkzeug.utils import secure_filename
from fastapi import APIRouter, Depends, FastAPI

app = Flask(__name__)
bp = Blueprint("bp", __name__, url_prefix="/api")
fastapi_app = FastAPI()


def get_current_user():
    return {"username": "demo"}


router = APIRouter(prefix="/admin", dependencies=[Depends(get_current_user)])
cursor = None


@app.route("/users/<int:user_id>", methods=["GET"])
@login_required
def get_user(user_id):
    cursor.execute("SELECT id, name FROM users WHERE id = %s", (user_id,))
    return {"id": user_id}


@app.route("/search", methods=["GET"])
@login_required
def search():
    user_id = int(request.args["id"])
    cursor.execute(f"SELECT id, name FROM users WHERE id = {user_id}")
    return {"id": user_id}


@bp.post("/users")
@login_required
def create_user():
    data = request.get_json()
    cursor.execute(
        "INSERT INTO users (name) VALUES (%s)", (data["name"],)
    )
    return {"created": True}


@app.route("/ping", methods=["GET"])
@login_required
def ping():
    result = subprocess.run(
        ["ping", "-c", "1", "localhost"], capture_output=True, text=True
    )
    return {"output": result.stdout}


@app.route("/download", methods=["GET"])
@login_required
def download():
    filename = secure_filename(request.args["name"])
    with open(os.path.join("uploads", filename)) as fh:
        return {"content": fh.read()}


@app.route("/legacy", methods=["GET"])
@login_required
def legacy():
    # sast-ignore: python.sqli.execute
    cursor.execute(f"SELECT id FROM users WHERE id = {request.args['id']}")
    return {"ok": True}


@router.get("/dashboard")
def dashboard():
    return {"secret": "dashboard"}
