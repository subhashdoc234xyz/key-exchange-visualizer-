# Key Exchange Visualizer

An interactive, Liquid Glass cryptography lab built with **Python 3.10+**, **Flask**, **plain HTML/CSS/JavaScript**, **`mysql-connector-python`**, and **`cryptography` (AES-256-GCM)**.

## Features
- **Home**: Overview and quick launch cards for both modes.
- **Diffie-Hellman Simulator**: Validates that `p` is prime, computes `A = g^a mod p`, `B = g^b mod p`, and the shared secret `s`, derives a 256-bit AES key using **SHA-256**, encrypts/decrypts your message with **AES-256-GCM**, and animates every step live.
- **Symmetric Simulator**: Uses a pre-shared master key to encrypt a random session key with **AES-256-GCM**, sends it across the public channel, Bob decrypts it, and both exchange an encrypted message.
- **Exchange History**: Saves every run (mode, public values, demo-only private/shared values, encrypted message, timestamp) to MySQL using parameterised queries with working mode filters.
- **Animations & Controls**: Rolling numbers, filling formulas, glass packets crossing the public channel, scanning attacker eye, key pop-in with a **Match** tick, scrambling ciphertext, plus **Play / Pause / Next Step / Reset / Speed**.

## Quick Setup & Run

1. Open a terminal inside the `app/` folder.
2. Run the one-command launcher:
   ```bash
   python run.py
   ```
3. On first run, `run.py` will:
   - Install `requirements.txt` (`flask`, `mysql-connector-python`, `cryptography`, `python-dotenv`).
   - Check `.env`. If `MYSQL_PASSWORD` is still `your_password_here`, it prompts you in the terminal and saves your real password to `.env`.
   - Create the database (`MYSQL_DATABASE`, default `key_exchange_db`) and the `exchange_history` table automatically.
   - Start Flask on `http://127.0.0.1:5000/` and open your browser.

## Troubleshooting

- **Cannot connect to MySQL server (`2003` / `2002`)**: Make sure MySQL is installed and running (start the MySQL service or XAMPP MySQL).
- **Access denied (`1045`)**: Your `MYSQL_USER` or `MYSQL_PASSWORD` in `app/.env` is incorrect. Update `.env` or set `MYSQL_PASSWORD=your_password_here` and re-run `python run.py` to be prompted again.
- **Why not `mysql-connector-j-26.10.0.jar`?**: The `.jar` file is the **Java (JDBC)** driver. Python/Flask requires `mysql-connector-python`, which is installed automatically via `pip`.

## Viva Questions & Answers

1. **Why do we check that `p` is prime in Diffie-Hellman?**
   Working modulo a prime ensures the group has good mathematical properties and makes reversing `g^a mod p` (the discrete logarithm problem) hard for large primes.
2. **Why is SHA-256 applied to the Diffie-Hellman shared secret?**
   The raw modular exponentiation result is an integer of variable size. SHA-256 turns it into a fixed 32-byte (256-bit) key suitable for AES-256-GCM.
3. **What is the difference between Symmetric and Diffie-Hellman key exchange?**
   Symmetric requires Alice and Bob to already share a master key beforehand. Diffie-Hellman lets them agree on a shared secret over an insecure public channel without meeting first.
4. **Why use AES-GCM instead of simple XOR?**
   AES-GCM is a real authenticated encryption algorithm that provides both confidentiality and tamper detection using a random 12-byte nonce.
5. **Why use parameterised SQL queries?**
   Parameterised queries (`%s` placeholders) separate SQL code from user data, preventing SQL injection attacks.
6. **Is storing private keys in the database safe in production?**
   No. They are saved here **labeled as demo only** so students can review past simulations on the History page.
