
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
import sqlite3
import os
from dotenv import load_dotenv

from app.database import get_connection, create_tables
load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY")
app = FastAPI(title="DevSecOps Security Gate")
ph = PasswordHasher()




# Input models
class User(BaseModel):
    username: str
    email: str
    password: str


class Login(BaseModel):
    username: str
    password: str

def hash_password(password):
    return ph.hash(password)

def verify_password(password, hashed_password):
    try:
        return ph.verify(hashed_password, password)
    except (VerifyMismatchError, VerificationError):
        return False

# Initialize database
@app.on_event("startup")
def startup():
    create_tables()


# Home route
@app.get("/")
def home():
    return {
        "message": "DevSecOps Security Gate API is running",
        "status": "success"
    }


# User registration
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


# User login
@app.post("/login")
def login(user: Login):
    conn = get_connection()
    result = conn.execute(
        "SELECT * FROM users WHERE username = ?",
        (user.username,)
    ).fetchone()
    conn.close()

    if result and verify_password(user.password, result["password"]):
        return {"message": "Login successful", "user_id": result["id"]}

    raise HTTPException(status_code=401, detail="Invalid credentials")


@app.get("/users/search")
def search_users(username: str):
    conn = get_connection()

    query = """
        SELECT id, username, email
        FROM users
        WHERE username LIKE ?
    """

    result = conn.execute(
        query,
        (f"%{username}%",)
    ).fetchall()

    conn.close()

    return [dict(user) for user in result]
@app.get("/users/{user_id}")
def get_user(user_id: int):
    conn = get_connection()

    result = conn.execute(
        """
        SELECT id, username, email
        FROM users
        WHERE id = ?
        """,
        (user_id,)
    ).fetchone()

    conn.close()

    if not result:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    return dict(result)
