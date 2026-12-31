"""
Flask web server for Key Exchange Visualizer.
Serves the 4 Stitch Liquid Glass screens and provides JSON API endpoints
for Diffie-Hellman, Symmetric AES-GCM, random generation, and MySQL history.
"""

from __future__ import annotations

from flask import Flask, jsonify, render_template, request

from crypto_logic import FieldValidationError, generate_random_params, run_exchange
from db import fetch_history, init_db, save_exchange

app = Flask(__name__)


@app.route("/")
def home():
    """Render the Home screen."""
    return render_template("home.html")


@app.route("/diffie-hellman")
def diffie_hellman():
    """Render the Diffie-Hellman simulator screen."""
    return render_template("diffie_hellman.html")


@app.route("/symmetric")
def symmetric():
    """Render the Symmetric Key Exchange simulator screen."""
    return render_template("symmetric.html")


@app.route("/history")
def history():
    """Render the Exchange History screen."""
    mode_filter = request.args.get("mode", "all")
    rows, db_error = fetch_history(mode_filter)
    return render_template("history.html", rows=rows, db_error=db_error, active_filter=mode_filter)


@app.route("/api/random/<mode>", methods=["GET"])
def api_random(mode: str):
    """Return valid random parameters for the requested mode."""
    try:
        data = generate_random_params(mode)
        return jsonify({"ok": True, "data": data})
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.route("/api/simulate", methods=["POST"])
def api_simulate():
    """Run the key exchange & AES-256-GCM encryption/decryption and save to MySQL."""
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get("mode", "")).strip()
    save_flag = bool(payload.get("save", True))

    try:
        result = run_exchange(mode, payload)
    except FieldValidationError as exc:
        return jsonify({"ok": False, "field": exc.field, "error": str(exc)}), 400
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Encryption error: {exc}"}), 500

    db_saved = False
    db_message = ""
    if save_flag:
        db_saved, db_message = save_exchange(
            mode=result["mode"],
            public_values=result["public_values"],
            private_shared_demo=result["private_shared_demo"],
            encrypted_message=result["ciphertext_hex"],
        )

    result["db_saved"] = db_saved
    result["db_message"] = db_message
    return jsonify({"ok": True, "data": result})


@app.route("/api/history", methods=["GET"])
def api_history():
    """Return exchange history records as JSON with optional mode filter."""
    mode_filter = request.args.get("mode", "all")
    rows, db_error = fetch_history(mode_filter)
    if db_error:
        return jsonify({"ok": False, "error": db_error, "rows": []}), 503
    return jsonify({"ok": True, "rows": rows})


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
