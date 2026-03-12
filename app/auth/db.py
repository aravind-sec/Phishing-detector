import sqlite3
import hashlib
import os
import os, sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(2):
    _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from config.settings import DB_PATH


def get_connection():
    return sqlite3.connect(DB_PATH)


def init_db():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            url TEXT NOT NULL,
            result TEXT NOT NULL,
            confidence REAL,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def register_user(username: str, password: str, email: str) -> tuple[bool, str]:
    try:
        conn = get_connection()
        cursor = conn.cursor()

        # Check if username already exists
        cursor.execute("SELECT id FROM users WHERE username=?", (username,))
        if cursor.fetchone():
            conn.close()
            return False, "Username already exists."

        # Check if email already exists
        cursor.execute("SELECT id FROM users WHERE email=?", (email,))
        if cursor.fetchone():
            conn.close()
            return False, "Email already registered."

        cursor.execute(
            "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
            (username, hash_password(password), email)
        )

        conn.commit()
        conn.close()

        return True, "Account created successfully."

    except sqlite3.IntegrityError:
        return False, "Username or email already exists."
    except Exception as e:
        return False, str(e)


def login_user(username: str, password: str) -> tuple[bool, dict | str]:
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, username, email FROM users WHERE username=? AND password=?",
        (username, hash_password(password))
    )

    row = cursor.fetchone()
    conn.close()

    if row:
        return True, {"id": row[0], "username": row[1], "email": row[2]}

    return False, "Invalid username or password."


def save_scan(user_id: int, url: str, result: str, confidence: float):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO scan_history (user_id, url, result, confidence) VALUES (?, ?, ?, ?)",
        (user_id, url, result, confidence)
    )

    conn.commit()
    conn.close()


def get_scan_history(user_id: int, limit: int = 20) -> list:
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT url, result, confidence, scanned_at FROM scan_history WHERE user_id=? ORDER BY scanned_at DESC LIMIT ?",
        (user_id, limit)
    )

    rows = cursor.fetchall()
    conn.close()

    return rows
