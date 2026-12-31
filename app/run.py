"""
One-command launcher for Key Exchange Visualizer:
  python run.py

1. Installs required Python packages from requirements.txt.
2. Reads MySQL credentials from .env (asks in the terminal if password is missing or still the placeholder).
3. Creates the MySQL database and table automatically (shows clear errors if MySQL is stopped or password is wrong).
4. Starts the Flask server and opens the browser.
"""

from __future__ import annotations

import getpass
import os
import subprocess
import sys
import threading
import time
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, ".env")
REQ_PATH = os.path.join(BASE_DIR, "requirements.txt")
PLACEHOLDER_PASSWORD = "your_password_here"


def install_requirements() -> None:
    """Install dependencies from requirements.txt using the active Python interpreter."""
    print("[1/4] Checking and installing Python requirements...")
    if not os.path.exists(REQ_PATH):
        print(f"ERROR: requirements.txt not found at {REQ_PATH}")
        sys.exit(1)
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", REQ_PATH])
    except subprocess.CalledProcessError as exc:
        print(f"ERROR: Failed to install requirements ({exc}).")
        print("Try running: pip install -r requirements.txt")
        sys.exit(1)


def _read_env_dict() -> dict[str, str]:
    """Read key=value lines from .env without losing defaults."""
    data = {
        "MYSQL_HOST": "localhost",
        "MYSQL_PORT": "3306",
        "MYSQL_USER": "root",
        "MYSQL_PASSWORD": PLACEHOLDER_PASSWORD,
        "MYSQL_DATABASE": "key_exchange_db",
    }
    if os.path.exists(ENV_PATH):
        with open(ENV_PATH, "r", encoding="utf-8") as f:
            for line in f:
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                key, val = stripped.split("=", 1)
                data[key.strip()] = val.strip()
    return data


def _write_env_dict(data: dict[str, str]) -> None:
    """Save MySQL settings back to app/.env."""
    with open(ENV_PATH, "w", encoding="utf-8") as f:
        for key in ("MYSQL_HOST", "MYSQL_PORT", "MYSQL_USER", "MYSQL_PASSWORD", "MYSQL_DATABASE"):
            f.write(f"{key}={data.get(key, '')}\n")


def ensure_env_configured() -> None:
    """Prompt for MySQL password in the terminal if missing or still the placeholder."""
    print("[2/4] Checking .env MySQL configuration...")
    env_data = _read_env_dict()
    pw = env_data.get("MYSQL_PASSWORD", "")

    if not os.path.exists(ENV_PATH) or pw == "" or pw == PLACEHOLDER_PASSWORD:
        print("MySQL password is not set yet (or still using the placeholder).")
        if sys.stdin.isatty():
            host = input(f"MySQL Host [{env_data['MYSQL_HOST']}]: ").strip() or env_data["MYSQL_HOST"]
            port = input(f"MySQL Port [{env_data['MYSQL_PORT']}]: ").strip() or env_data["MYSQL_PORT"]
            user = input(f"MySQL User [{env_data['MYSQL_USER']}]: ").strip() or env_data["MYSQL_USER"]
            password = getpass.getpass(f"MySQL Password for '{user}': ")
            database = input(f"MySQL Database [{env_data['MYSQL_DATABASE']}]: ").strip() or env_data["MYSQL_DATABASE"]
            env_data.update({
                "MYSQL_HOST": host,
                "MYSQL_PORT": port,
                "MYSQL_USER": user,
                "MYSQL_PASSWORD": password,
                "MYSQL_DATABASE": database,
            })
            _write_env_dict(env_data)
            print("Saved MySQL credentials to app/.env")
        else:
            print("Non-interactive terminal detected. Please edit app/.env with your real MYSQL_PASSWORD.")


def setup_database() -> None:
    """Initialize the MySQL database and table automatically."""
    print("[3/4] Setting up MySQL database and table...")
    from db import init_db

    ok, message = init_db()
    if ok:
        print(f"OK: {message}")
    else:
        print(f"WARNING: {message}")
        print("The web app will still start so you can explore the visualizer,")
        print("but saving/viewing History requires a running MySQL server and valid .env credentials.")


def open_browser_later(url: str) -> None:
    """Open the default browser shortly after Flask begins listening."""
    time.sleep(1.2)
    webbrowser.open(url)


def main() -> None:
    os.chdir(BASE_DIR)
    install_requirements()
    ensure_env_configured()
    setup_database()

    url = "http://127.0.0.1:5000/"
    print(f"[4/4] Starting Flask server at {url} ...")
    print("Press Ctrl+C to stop the server.")
    threading.Thread(target=open_browser_later, args=(url,), daemon=True).start()

    from app import app
    app.run(host="127.0.0.1", port=5000, debug=False)


if __name__ == "__main__":
    main()
