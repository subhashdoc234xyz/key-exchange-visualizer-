# Key Exchange Visualizer

An interactive **Transparent White Liquid Glass** cryptography lab built with **Python 3.10+**, **Flask**, **plain HTML/CSS/JavaScript**, **`mysql-connector-python`**, and **`cryptography` (AES-256-GCM)**.

## Features
- **Home**: Overview and quick launch cards for both key exchange modes.
- **Diffie-Hellman Simulator**: Editable prime `p` (5–10007), generator `g` (2–`p-2`), secrets `a` and `b` (1–`p-2`), and message. Validates inputs, computes `A = g^a mod p`, `B = g^b mod p`, and the shared secret `s`, derives a 256-bit AES key using **SHA-256**, and encrypts/decrypts with **AES-256-GCM**.
- **Symmetric Simulator**: Editable 32-hex-character master key and session key. Alice encrypts the session key with the master key using **AES-256-GCM**, Bob decrypts it, and both exchange an encrypted message.
- **Exchange History**: Saves every run (mode, public values, demo-only private/shared values, encrypted message, timestamp) to MySQL using parameterised queries with working mode filters.
- **Live Animations & Speed Controls**: Rolling numbers, filling formulas, glass packets crossing the public channel, scanning attacker eye, key pop-in with a **Match** tick, scrambling ciphertext, **Play / Pause / Next Step / Reset**, and speed options **`0.1x`, `0.25x`, `0.5x`, `0.75x`, `1x`, `1.5x`, `2x`** (adjustable while playing).

## Project Structure
```text
app/
  app.py               # Flask web server & JSON API
  crypto_logic.py      # Diffie-Hellman & Symmetric AES-256-GCM logic (match-case)
  db.py                # MySQL connection, auto-setup & parameterised queries
  run.py               # One-command launcher (installs deps, configures .env, starts server)
  requirements.txt     # Python dependencies
  .env.example         # Example MySQL environment variables (.env is gitignored)
  static/animations.css
  templates/
    home.html
    diffie_hellman.html
    symmetric.html
    history.html
```

## Quick Setup & Run

1. Open a terminal inside the `app/` folder:
   ```bash
   cd app
   python run.py
   ```
2. On first run, `run.py` will:
   - Install `requirements.txt` (`flask`, `mysql-connector-python`, `cryptography`, `python-dotenv`).
   - Prompt for your MySQL credentials if `.env` still uses `your_password_here`, and save them to `app/.env`.
   - Create the database (`MYSQL_DATABASE`, default `key_exchange_db`) and `exchange_history` table automatically.
   - Start Flask at `http://127.0.0.1:5000/` and open your browser.

## Troubleshooting
- **Cannot connect to MySQL (`2003` / `2002`)**: Make sure MySQL is running and `MYSQL_HOST` is set to `localhost` in `app/.env`.
- **Access denied (`1045`)**: Check `MYSQL_USER` and `MYSQL_PASSWORD` in `app/.env`.
- **Why not `mysql-connector-j-26.10.0.jar`?**: The `.jar` file is for Java (JDBC). Python/Flask uses `mysql-connector-python`, installed automatically via `pip`.
