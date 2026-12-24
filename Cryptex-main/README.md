# Cryptex Web Project

Cryptex is a secure hidden messaging web app that hides encrypted messages inside media files (images, audio, video). It includes a responsive UI and a simple authentication system.

## Getting started

1. Create and activate a virtual environment:

```powershell
python -m venv .venv
.\.venv\Scripts\activate
```

2. Install dependencies:

```powershell
pip install -r requirements.txt
```

3. Run the server:

```powershell
python app.py
```

4. Open a browser at: `http://localhost:5000`

### Optional: Use MySQL instead of SQLite

By default the app uses SQLite (`users.db`). To switch to MySQL, set these environment variables before running:

- `MYSQL_HOST` (hostname or IP)
- `MYSQL_USER` (MySQL username with CREATE DATABASE rights)
- `MYSQL_PASSWORD` (MySQL password)
- `MYSQL_DATABASE` (database name)

The app will automatically create the database if it doesn't exist (requires CREATE DATABASE rights for the MySQL user).

Example (PowerShell):

```powershell
$env:MYSQL_HOST = '127.0.0.1'
$env:MYSQL_USER = 'myuser'
$env:MYSQL_PASSWORD = 'mypassword'
$env:MYSQL_DATABASE = 'cryptex'
python app.py
```

The app will automatically use MySQL if `MYSQL_HOST` is set.

## Authentication

- The app allows **10 free encryptions per browser session** without logging in.
- After 10 uses, users must **sign up** or **log in** to continue.
- Logged-in users have unlimited access until they log out.

## API (for integration)

### POST /api/encode

- Expects `multipart/form-data` with fields `file` (media file) and `message` (text).
- Returns a JSON object with `{ "success": true, "code": "123456" }`.

### POST /api/decode

- Expects `multipart/form-data` with field `code`.
- Returns a JSON object with `{ "success": true, "image": "<base64>" }`.

### POST /api/decrypt_message

- Expects `multipart/form-data` with field `code`.
- Returns a JSON object with `{ "success": true, "message": "...", "image": "<base64>" }`.
# Cryptex
