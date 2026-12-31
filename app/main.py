
from fastapi import FastAPI, HTTPException, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from dotenv import load_dotenv
from app.database import get_connection, create_tables
from pathlib import Path
from urllib.parse import urlparse
import subprocess
import tempfile
import sqlite3
import os
import shutil

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = os.getenv("SECRET_KEY")

app = FastAPI(title="DevSecOps Security Gate")

app.mount(
    "/static",
    StaticFiles(directory=str(BASE_DIR / "static")),
    name="static"
)

templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

ph = PasswordHasher()


class User(BaseModel):
    username: str
    email: str
    password: str


class Login(BaseModel):
    username: str
    password: str


class ScanRequest(BaseModel):
    repo_url: str


def hash_password(password):
    return ph.hash(password)


def verify_password(password, hashed_password):
    try:
        return ph.verify(hashed_password, password)
    except (VerifyMismatchError, VerificationError):
        return False


def run_scanner(command, timeout=300):
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout
        )

        return {
            "success": result.returncode in (0, 1),
            "return_code": result.returncode,
            "output": result.stdout[-12000:],
            "error": result.stderr[-4000:]
        }

    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "return_code": -1,
            "output": "",
            "error": "Scanner timed out"
        }

    except Exception as error:
        return {
            "success": False,
            "return_code": -1,
            "output": "",
            "error": str(error)
        }


def docker_scanner(image, repo_path, scanner_args, timeout=300):
    return run_scanner([
        "docker",
        "run",
        "--rm",
        "--network", "none",
        "--memory", "1g",
        "--cpus", "1",
        "--pids-limit", "256",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "-v", f"{repo_path}:/repo:ro",
        image,
        *scanner_args
    ], timeout)


def run_gitleaks(repo_path):
    return docker_scanner(
        "ghcr.io/gitleaks/gitleaks:v8.30.1",
        repo_path,
        ["dir", "/repo", "--no-banner", "--report-format", "json", "--report-path", "/dev/stdout"]
    )


def run_semgrep(repo_path):
    return docker_scanner(
        "semgrep/semgrep",
        repo_path,
        ["semgrep", "scan", "--config", "p/default", "--json", "/repo/app"]
    )


def run_trivy(repo_path):
    return docker_scanner(
        "aquasec/trivy:latest",
        repo_path,
        ["fs", "--format", "json", "--scanners", "vuln,secret,misconfig", "/repo"]
    )


def run_checkov(repo_path):
    return docker_scanner(
        "bridgecrew/checkov:latest",
        repo_path,
        ["-d", "/repo", "--framework", "dockerfile", "-o", "json"]
    )


@app.on_event("startup")
def startup():
    create_tables()


@app.get("/")
def home(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={}
    )


@app.get("/dashboard")
def dashboard(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={}
    )


@app.post("/register")
def register(user: User):
    conn = get_connection()

    try:
        conn.execute(
            """
            INSERT INTO users (username, email, password)
            VALUES (?, ?, ?)
            """,
            (
                user.username,
                user.email,
                hash_password(user.password)
            )
        )

        conn.commit()

        return {"message": "User registered successfully"}

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=400,
            detail="Username or email already exists"
        )

    finally:
        conn.close()


@app.post("/login")
def login(user: Login):
    conn = get_connection()

    try:
        result = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (user.username,)
        ).fetchone()
    finally:
        conn.close()

    if result and verify_password(user.password, result["password"]):
        return {
            "message": "Login successful",
            "user_id": result["id"]
        }

    raise HTTPException(
        status_code=401,
        detail="Invalid credentials"
    )


@app.get("/users/search")
def search_users(username: str):
    conn = get_connection()

    try:
        result = conn.execute(
            """
            SELECT id, username, email
            FROM users
            WHERE username LIKE ?
            """,
            (f"%{username}%",)
        ).fetchall()

        return [dict(user) for user in result]

    finally:
        conn.close()


@app.get("/users/{user_id}")
def get_user(user_id: int):
    conn = get_connection()

    try:
        result = conn.execute(
            """
            SELECT id, username, email
            FROM users
            WHERE id = ?
            """,
            (user_id,)
        ).fetchone()

        if not result:
            raise HTTPException(
                status_code=404,
                detail="User not found"
            )

        return dict(result)

    finally:
        conn.close()


@app.post("/scan")
def scan_repository(scan: ScanRequest):
    repo_url = scan.repo_url.strip()
    parsed = urlparse(repo_url)

    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise HTTPException(
            status_code=400,
            detail="Only HTTPS GitHub repository URLs are accepted"
        )

    parts = parsed.path.strip("/").split("/")

    if len(parts) != 2 or not all(parts):
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub repository URL"
        )

    owner, repository = parts
    repository = repository.removesuffix(".git")

    if any(
        not part.replace("-", "").replace("_", "").isalnum()
        for part in (owner, repository)
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid repository name"
        )

    with tempfile.TemporaryDirectory(prefix="securegate_") as temp_dir:
        destination = Path(temp_dir) / "repository"

        try:
            subprocess.run(
                [
                    "git",
                    "clone",
                    "--depth",
                    "1",
                    "--no-recurse-submodules",
                    f"https://github.com/{owner}/{repository}.git",
                    str(destination)
                ],
                capture_output=True,
                text=True,
                timeout=90,
                check=True
            )

        except subprocess.TimeoutExpired:
            raise HTTPException(
                status_code=408,
                detail="Repository cloning timed out"
            )

        except (subprocess.CalledProcessError, FileNotFoundError):
            raise HTTPException(
                status_code=400,
                detail="Unable to clone repository. Check the URL and Git installation."
            )

        results = {
            "Gitleaks": run_gitleaks(destination),
            "Semgrep": run_semgrep(destination),
            "Trivy": run_trivy(destination),
            "Checkov": run_checkov(destination)
        }

        files_detected = sum(
            1 for path in destination.rglob("*")
            if path.is_file() and ".git" not in path.parts
        )

    return {
        "message": "Security scan completed",
        "repository": f"{owner}/{repository}",
        "files_detected": files_detected,
        "scanner_results": results
    }
