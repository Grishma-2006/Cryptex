"""Simple Flask web server for Cryptex.

This server renders a responsive frontend and provides a small JSON API for message encoding/decoding.

Run:
    python -m venv .venv
    .\\.venv\\Scripts\\activate
    pip install -r requirements.txt
    python app.py

Then open http://localhost:5000
"""

from __future__ import annotations

import base64
import io
import os
import random
import string
import threading
import time
from datetime import timedelta
from typing import Any, Dict, Optional

import pymysql
import sqlite3
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from flask import (
    Flask,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from PIL import Image

# App configuration
app = Flask(__name__, static_folder=".", static_url_path="")
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-123")
app.permanent_session_lifetime = timedelta(days=7)

# Allow uploads up to 16MB (adjust as needed)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

# Temporary storage for encrypted images
TEMP_DIR = "temp_encrypted"
os.makedirs(TEMP_DIR, exist_ok=True)

# In-memory storage: code -> {'path': str, 'timestamp': float, 'mime': str}
encrypted_storage: Dict[str, Dict[str, Any]] = {}

# Expiration time: 15 minutes
EXPIRATION_SECONDS = 15 * 60

# Free usage
MAX_FREE_ATTEMPTS = 10


class DBWrapper:
    """A simple wrapper that provides a uniform execute/commit/close API.

    This allows the rest of the app to use the same code for SQLite and MySQL.
    """

    def __init__(self, conn: Any, use_mysql: bool):
        self.conn = conn
        self.use_mysql = use_mysql

    def execute(self, sql: str, params: tuple = ()):  # type: ignore[override]
        if self.use_mysql:
            cur = self.conn.cursor()
            cur.execute(sql, params)
            return cur
        return self.conn.execute(sql, params)

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


def get_db():
    """Get a DB connection for the current request.

    Defaults to SQLite (`users.db`). To use MySQL instead, set these env vars:
      MYSQL_HOST, MYSQL_USER, MYSQL_PASSWORD, MYSQL_DATABASE

    The same code paths work for both SQLite and MySQL.
    """
    use_mysql = os.getenv("MYSQL_HOST") is not None

    if "db" not in g:
        if use_mysql:
            conn = pymysql.connect(
                host=os.getenv("MYSQL_HOST"),
                user=os.getenv("MYSQL_USER"),
                password=os.getenv("MYSQL_PASSWORD"),
                database=os.getenv("MYSQL_DATABASE"),
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=True,
            )
        else:
            conn = sqlite3.connect("users.db")
            conn.row_factory = sqlite3.Row
        g.db = DBWrapper(conn, use_mysql)

    return g.db


@app.teardown_appcontext
def close_db(exception: Optional[BaseException] = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    """Initialize the user database.

    This supports two modes:
    - SQLite (default): uses `users.db` in the project folder
    - MySQL (optional): requires MYSQL_HOST/MYSQL_USER/MYSQL_PASSWORD/MYSQL_DATABASE

    Set MYSQL_HOST to enable MySQL mode.
    For MySQL, the database will be created automatically if it doesn't exist
    (requires CREATE DATABASE rights for the MySQL user).
    """
    use_mysql = os.getenv("MYSQL_HOST") is not None

    if use_mysql:
        # First connect without database to check/create it
        conn = pymysql.connect(
            host=os.getenv("MYSQL_HOST"),
            user=os.getenv("MYSQL_USER"),
            password=os.getenv("MYSQL_PASSWORD"),
            cursorclass=pymysql.cursors.DictCursor,
        )
        db_name = os.getenv("MYSQL_DATABASE")
        
        # Check if database exists
        conn.execute("SHOW DATABASES")
        databases = conn.fetchall()
        db_exists = any(db['Database'] == db_name for db in databases)
        
        if not db_exists:
            # Create the database
            conn.execute(f"CREATE DATABASE {db_name}")
            print(f"Created MySQL database: {db_name}")
        
        conn.close()
        
        # Now connect to the database
        conn = pymysql.connect(
            host=os.getenv("MYSQL_HOST"),
            user=os.getenv("MYSQL_USER"),
            password=os.getenv("MYSQL_PASSWORD"),
            database=db_name,
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=True,
        )
        create_sql = """CREATE TABLE IF NOT EXISTS users (
            id INT PRIMARY KEY AUTO_INCREMENT,
            username VARCHAR(255) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL,
            security_question TEXT,
            security_answer TEXT
        )"""
    else:
        conn = sqlite3.connect("users.db")
        conn.row_factory = sqlite3.Row
        create_sql = """CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            security_question TEXT,
            security_answer TEXT
        )"""

    conn.execute(create_sql)

    # Ensure older databases get updated with the security columns
    try:
        conn.execute("ALTER TABLE users ADD COLUMN security_question TEXT")
    except Exception:
        pass
    try:
        conn.execute("ALTER TABLE users ADD COLUMN security_answer TEXT")
    except Exception:
        pass

    conn.commit()
    conn.close()


def create_user(username: str, password: str, security_question: str, security_answer: str) -> bool:
    """Create a new user; returns False if username exists."""
    try:
        conn = get_db()
        use_mysql = os.getenv("MYSQL_HOST") is not None
        if use_mysql:
            sql = "INSERT INTO users (username, password, security_question, security_answer) VALUES (%s, %s, %s, %s)"
        else:
            sql = "INSERT INTO users (username, password, security_question, security_answer) VALUES (?, ?, ?, ?)"

        conn.execute(
            sql,
            (
                username,
                generate_password_hash(password),
                security_question.strip(),
                generate_password_hash(security_answer.strip()),
            ),
        )
        conn.commit()
        return True
    except Exception:
        return False


def verify_user(username: str, password: str) -> bool:
    """Verify username/password against the database."""
    conn = get_db()
    use_mysql = os.getenv("MYSQL_HOST") is not None
    if use_mysql:
        sql = "SELECT password FROM users WHERE username = %s"
    else:
        sql = "SELECT password FROM users WHERE username = ?"

    row = conn.execute(sql, (username,)).fetchone()
    if not row:
        return False
    return check_password_hash(row["password"], password)


def get_security_question(username: str) -> Optional[str]:
    """Return the stored security question for a given username."""
    conn = get_db()
    use_mysql = os.getenv("MYSQL_HOST") is not None
    if use_mysql:
        sql = "SELECT security_question FROM users WHERE username = %s"
    else:
        sql = "SELECT security_question FROM users WHERE username = ?"

    row = conn.execute(sql, (username,)).fetchone()
    if not row:
        return None
    return row["security_question"]


def check_security_answer(username: str, answer: str) -> bool:
    """Check the provided answer against the stored hashed answer."""
    conn = get_db()
    use_mysql = os.getenv("MYSQL_HOST") is not None
    if use_mysql:
        sql = "SELECT security_answer FROM users WHERE username = %s"
    else:
        sql = "SELECT security_answer FROM users WHERE username = ?"

    row = conn.execute(sql, (username,)).fetchone()
    if not row or not row["security_answer"]:
        return False
    return check_password_hash(row["security_answer"], answer.strip())


def update_user_password(username: str, new_password: str) -> bool:
    """Update the password for an existing user."""
    conn = get_db()
    use_mysql = os.getenv("MYSQL_HOST") is not None
    if use_mysql:
        sql = "UPDATE users SET password = %s WHERE username = %s"
    else:
        sql = "UPDATE users SET password = ? WHERE username = ?"

    cur = conn.execute(sql, (generate_password_hash(new_password), username))
    conn.commit()
    return cur.rowcount > 0


def get_free_attempts_left() -> int:
    """Return the number of remaining free attempts for anonymous users."""
    if session.get("username"):
        return MAX_FREE_ATTEMPTS
    used = int(session.get("free_uses", 0))
    return max(0, MAX_FREE_ATTEMPTS - used)


def consume_free_attempt() -> None:
    """Consume one free attempt for anonymous users."""
    if session.get("username"):
        return
    used = int(session.get("free_uses", 0))
    session["free_uses"] = used + 1


# Background cleanup thread
def cleanup_expired() -> None:
    while True:
        current_time = time.time()
        to_remove = []
        for code, data in list(encrypted_storage.items()):
            if current_time - data["timestamp"] > EXPIRATION_SECONDS:
                try:
                    os.remove(data["path"])
                except FileNotFoundError:
                    pass
                to_remove.append(code)
        for code in to_remove:
            encrypted_storage.pop(code, None)
        time.sleep(60)  # Check every minute


cleanup_thread = threading.Thread(target=cleanup_expired, daemon=True)
cleanup_thread.start()


def _derive_key(code: str) -> bytes:
    """Derive a 32-byte key from the 6-digit code."""
    salt = b"static_salt"  # In production, use a random salt per message
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return base64.urlsafe_b64encode(kdf.derive(code.encode()))


def _encrypt_message(message: str, code: str) -> str:
    """Encrypt a message using the code as key."""
    key = _derive_key(code)
    f = Fernet(key)
    encrypted = f.encrypt(message.encode())
    return encrypted.decode()


def _decrypt_message(encrypted: str, code: str) -> str:
    """Decrypt a message using the code as key."""
    key = _derive_key(code)
    f = Fernet(key)
    decrypted = f.decrypt(encrypted.encode())
    return decrypted.decode()


def _hide_message_in_image(image: Image.Image, message: str) -> Image.Image:
    """Hide a message in an image using LSB steganography."""
    image = image.convert("RGB")
    width, height = image.size

    message_bytes = message.encode("utf-8")
    binary_message = "".join(f"{b:08b}" for b in message_bytes)
    binary_message += "1111111111111110"  # Delimiter

    max_bits = width * height * 3
    if len(binary_message) > max_bits:
        raise ValueError("Message too long for this image")

    data = bytearray(image.tobytes())
    for i, bit in enumerate(binary_message):
        data[i] = (data[i] & 0xFE) | int(bit)

    return Image.frombytes("RGB", (width, height), bytes(data))


def _extract_message_from_image(image: Image.Image) -> str:
    """Extract a message from an image using LSB steganography."""
    image = image.convert("RGB")
    data = image.tobytes()

    bits = "".join(str(b & 1) for b in data)
    delimiter = "1111111111111110"
    end_index = bits.find(delimiter)
    if end_index == -1:
        raise ValueError("No hidden message found")

    bits = bits[:end_index]

    message_bytes = bytearray()
    for i in range(0, len(bits), 8):
        byte = bits[i : i + 8]
        if len(byte) == 8:
            message_bytes.append(int(byte, 2))

    return message_bytes.decode("utf-8", errors="replace")


@app.route("/")
def index() -> Any:
    """Main application view."""
    session.permanent = True
    return render_template(
        "index.html",
        is_authenticated=bool(session.get("username")),
        username=session.get("username"),
        free_attempts_left=get_free_attempts_left(),
        max_free_attempts=MAX_FREE_ATTEMPTS,
        app_data={
            "isAuthenticated": bool(session.get("username")),
            "freeAttemptsLeft": get_free_attempts_left(),
        },
    )


@app.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not username or not password:
            flash("Please enter both username and password.", "error")
            return render_template("login.html")

        if verify_user(username, password):
            session["username"] = username
            session["free_uses"] = 0
            flash("Successfully logged in.", "success")
            return redirect(url_for("index"))

        flash("Invalid username or password.", "error")
        return render_template("login.html")

    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup() -> Any:
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        security_question = (request.form.get("security_question") or "").strip()
        security_answer = (request.form.get("security_answer") or "").strip()

        if not username or not password or not security_question or not security_answer:
            flash("Please fill out all fields to create an account.", "error")
            return render_template("signup.html")

        if create_user(username, password, security_question, security_answer):
            session["username"] = username
            session["free_uses"] = 0
            flash("Account created. You are now logged in!", "success")
            return redirect(url_for("index"))

        flash("Username already exists. Please choose another.", "error")
        return render_template("signup.html")

    return render_template("signup.html")


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password() -> Any:
    """Handle password recovery using a security question."""
    if request.method == "POST":
        step = request.form.get("step", "request")
        username = (request.form.get("username") or "").strip()

        if step == "request":
            if not username:
                flash("Please enter your username.", "error")
                return render_template("forgot_password.html", step="request")

            question = get_security_question(username)
            if not question:
                flash(
                    "No account found or security question is not set. Please sign up.",
                    "error",
                )
                return render_template("forgot_password.html", step="request")

            return render_template(
                "forgot_password.html",
                step="reset",
                username=username,
                question=question,
            )

        if step == "reset":
            answer = (request.form.get("answer") or "").strip()
            new_password = request.form.get("new_password") or ""

            if not username or not answer or not new_password:
                flash("Please provide all required fields.", "error")
                question = get_security_question(username) or ""
                return render_template(
                    "forgot_password.html",
                    step="reset",
                    username=username,
                    question=question,
                )

            if not check_security_answer(username, answer):
                flash("Incorrect security answer.", "error")
                question = get_security_question(username) or ""
                return render_template(
                    "forgot_password.html",
                    step="reset",
                    username=username,
                    question=question,
                )

            update_user_password(username, new_password)
            flash("Your password has been reset. You can now log in.", "success")
            return redirect(url_for("login"))

    return render_template("forgot_password.html", step="request")


@app.route("/logout")
def logout() -> Any:
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login"))


@app.route("/api/encode", methods=["POST"])
def api_encode() -> Any:
    """API endpoint to encode a message into an image and store it.

    Expects form data: file (uploaded file), message (string)
    Returns: JSON with success, code (6-digit)
    """
    if "file" not in request.files or "message" not in request.form:
        return jsonify(success=False, error="Missing file or message"), 400

    # Enforce free usage limit for anonymous users
    if not session.get("username") and get_free_attempts_left() <= 0:
        return (
            jsonify(
                success=False,
                error="You have used all free attempts. Please log in or sign up to continue.",
            ),
            403,
        )

    uploaded_file = request.files["file"]
    message = request.form["message"]

    if not uploaded_file or not message:
        return jsonify(success=False, error="Invalid file or message"), 400

    try:
        code = "".join(random.choices(string.digits, k=6))
        while code in encrypted_storage:
            code = "".join(random.choices(string.digits, k=6))

        encrypted_message = _encrypt_message(message, code)

        image = Image.open(uploaded_file)
        encoded_image = _hide_message_in_image(image, encrypted_message)

        filename = f"{code}.png"
        filepath = os.path.join(TEMP_DIR, filename)
        encoded_image.save(filepath, format="PNG")

        encrypted_storage[code] = {
            "path": filepath,
            "timestamp": time.time(),
            "mime": "image/png",
        }

        consume_free_attempt()
        return jsonify(success=True, code=code)

    except Exception as e:
        return jsonify(success=False, error=str(e)), 400


@app.route("/api/decode", methods=["POST"])
def api_decode() -> Any:
    """API endpoint to retrieve stored image using code.

    Expects form data: code (6-digit string)
    Returns: JSON with success, image (base64)
    """
    code = request.form.get("code")

    if not code or len(code) != 6 or not code.isdigit():
        return jsonify(success=False, error="Invalid code"), 400

    if code not in encrypted_storage:
        return jsonify(success=False, error="Invalid Decryption Key."), 400

    data = encrypted_storage[code]
    current_time = time.time()

    if current_time - data["timestamp"] > EXPIRATION_SECONDS:
        try:
            os.remove(data["path"])
        except FileNotFoundError:
            pass
        encrypted_storage.pop(code, None)
        return (
            jsonify(success=False, error="This code has expired. Please request a new encrypted message."),
            400,
        )

    try:
        image = Image.open(data["path"])
        img_byte_arr = io.BytesIO()
        image.save(img_byte_arr, format="PNG")
        img_byte_arr.seek(0)
        img_base64 = base64.b64encode(img_byte_arr.getvalue()).decode()

        return jsonify(success=True, image=img_base64)

    except Exception as e:
        return jsonify(success=False, error=str(e)), 400


@app.route("/api/decrypt_message", methods=["POST"])
def api_decrypt_message() -> Any:
    """API endpoint to decrypt a message and return its image using the code.

    Expects form data: code (6-digit string)
    Returns: JSON with success, message, and image (base64)
    """
    code = request.form.get("code")

    if not code or len(code) != 6 or not code.isdigit():
        return jsonify(success=False, error="Invalid code"), 400

    if code not in encrypted_storage:
        return jsonify(success=False, error="Invalid Decryption Key."), 400

    data = encrypted_storage[code]
    current_time = time.time()

    if current_time - data["timestamp"] > EXPIRATION_SECONDS:
        try:
            os.remove(data["path"])
        except FileNotFoundError:
            pass
        encrypted_storage.pop(code, None)
        return (
            jsonify(success=False, error="This code has expired. Please request a new encrypted message."),
            400,
        )

    try:
        image = Image.open(data["path"])
        encrypted_message = _extract_message_from_image(image)
        message = _decrypt_message(encrypted_message, code)
        img_byte_arr = io.BytesIO()
        image.save(img_byte_arr, format="PNG")
        img_base64 = base64.b64encode(img_byte_arr.getvalue()).decode()
        return jsonify(success=True, message=message, image=img_base64)

    except (InvalidToken, ValueError):
        return jsonify(success=False, error="Invalid Decryption Key."), 400
    except Exception as e:
        return jsonify(success=False, error=str(e)), 400


@app.errorhandler(404)
def handle_404(error: Any) -> Any:
    return render_template("login.html") if not session.get("username") else redirect(url_for("index"))


@app.errorhandler(500)
def handle_500(error: Any) -> Any:
    return jsonify(success=False, error="Server error"), 500


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
