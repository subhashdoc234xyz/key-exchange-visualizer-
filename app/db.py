"""
Database helper for Key Exchange Visualizer using mysql-connector-python.
- Reads MySQL login details from .env
- Creates the database and table automatically
- Uses parameterised queries to prevent SQL injection
"""

from __future__ import annotations

import os
from typing import Any

from dotenv import load_dotenv
import mysql.connector
from mysql.connector import Error, errorcode

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ENV_PATH = os.path.join(BASE_DIR, ".env")

DB_NAME_DEFAULT = "key_exchange_visualizer"


def load_db_config() -> dict[str, Any]:
    """Load MySQL connection settings from app/.env."""
    load_dotenv(ENV_PATH, override=False)
    return {
        "host": os.getenv("MYSQL_HOST", "localhost"),
        "port": int(os.getenv("MYSQL_PORT", "3306")),
        "user": os.getenv("MYSQL_USER", "root"),
        "password": os.getenv("MYSQL_PASSWORD", ""),
        "database": os.getenv("MYSQL_DATABASE", DB_NAME_DEFAULT),
    }


def _friendly_mysql_error(err: Error, cfg: dict[str, Any]) -> str:
    """Translate raw MySQL connector errors into clear, student-friendly messages."""
    if err.errno == errorcode.ER_ACCESS_DENIED_ERROR:
        return (
            f"Access denied for MySQL user '{cfg['user']}'@{cfg['host']}. "
            "Check MYSQL_USER and MYSQL_PASSWORD in app/.env."
        )
    if err.errno in (2003, 2002):
        return (
            f"Cannot connect to MySQL server at {cfg['host']}:{cfg['port']}. "
            "Make sure MySQL is installed and running (e.g., start the MySQL service or XAMPP)."
        )
    return f"MySQL error ({err.errno}): {err.msg}"


def init_db() -> tuple[bool, str]:
    """Create the database and exchange_history table automatically if they do not exist."""
    cfg = load_db_config()
    db_name = cfg["database"]
    try:
        conn = mysql.connector.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=cfg["user"],
            password=cfg["password"],
        )
        cursor = conn.cursor()
        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS `{db_name}` "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        )
        cursor.execute(f"USE `{db_name}`")
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS exchange_history (
                id INT AUTO_INCREMENT PRIMARY KEY,
                mode VARCHAR(32) NOT NULL,
                public_values TEXT NOT NULL,
                private_shared_demo TEXT NOT NULL,
                encrypted_message TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        conn.commit()
        cursor.close()
        conn.close()
        return True, f"Database '{db_name}' and table 'exchange_history' are ready."
    except Error as err:
        return False, _friendly_mysql_error(err, cfg)


def get_connection():
    """Open a connection to the configured MySQL database."""
    cfg = load_db_config()
    return mysql.connector.connect(
        host=cfg["host"],
        port=cfg["port"],
        user=cfg["user"],
        password=cfg["password"],
        database=cfg["database"],
    )


def save_exchange(
    mode: str,
    public_values: str,
    private_shared_demo: str,
    encrypted_message: str,
) -> tuple[bool, str]:
    """Save a simulation run using a parameterised INSERT query."""
    try:
        conn = get_connection()
        cursor = conn.cursor()
        query = (
            "INSERT INTO exchange_history "
            "(mode, public_values, private_shared_demo, encrypted_message) "
            "VALUES (%s, %s, %s, %s)"
        )
        cursor.execute(query, (mode, public_values, private_shared_demo, encrypted_message))
        conn.commit()
        cursor.close()
        conn.close()
        return True, "Saved to MySQL history."
    except Error as err:
        return False, _friendly_mysql_error(err, load_db_config())


def fetch_history(mode_filter: str | None = None) -> tuple[list[dict[str, Any]], str | None]:
    """Fetch saved exchange records, optionally filtered by mode, using parameterised SELECT."""
    try:
        conn = get_connection()
        cursor = conn.cursor(dictionary=True)
        if mode_filter and mode_filter.lower() != "all":
            query = (
                "SELECT id, mode, public_values, private_shared_demo, encrypted_message, created_at "
                "FROM exchange_history WHERE mode = %s ORDER BY created_at DESC, id DESC LIMIT 100"
            )
            cursor.execute(query, (mode_filter,))
        else:
            query = (
                "SELECT id, mode, public_values, private_shared_demo, encrypted_message, created_at "
                "FROM exchange_history ORDER BY created_at DESC, id DESC LIMIT 100"
            )
            cursor.execute(query)
        rows = cursor.fetchall()
        cursor.close()
        conn.close()

        for row in rows:
            if row.get("created_at") is not None:
                row["created_at"] = row["created_at"].strftime("%b %d, %Y %H:%M")
        return rows, None
    except Error as err:
        return [], _friendly_mysql_error(err, load_db_config())
