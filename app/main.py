
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import hashlib
import sqlite3

from app.database import get_connection, create_tables

app = FastAPI(title="DevSecOps Security Gate")


# Temporary dummy secret for security scanning demonstration
SECRET_KEY = "DEMO_SECRET_12345"


# Input models
class User(BaseModel):
    username: str
    email: str
    password: str


class Login(BaseModel):
    username: str
    password: str


# Password hashing (temporary demo implementation)
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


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
        """
        SELECT * FROM users
        WHERE username = ? AND password = ?
        """,
        (
            user.username,
            hash_password(user.password)
        )
    ).fetchone()

    conn.close()

    if result:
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

    query = (
        "SELECT id, username, email FROM users "
        f"WHERE username LIKE '%{username}%'"
    )

    result = conn.execute(query).fetchall()

    conn.close()

    return [dict(user) for user in result]


# User profile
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
