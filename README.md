# PhishGuard - Phishing URL & Email Detector

A Flask web application that analyses URLs and email text and explains **why** they look like phishing.
Built by Prathmesh as a Cyber Security final project.

## Features
- Secure registration/login (bcrypt hashing, session cookies, CSRF tokens)
- URL scanner (HTTPS, IP host, lookalike domains, risky TLDs, shorteners, keywords)
- Email scanner (scam phrases + every embedded link)
- Per-user scan history dashboard (SQLite)
- Admin panel (role-based access control)

## Setup
```bash
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000
```
Default admin: `admin` / `Admin@12345` (change via the `ADMIN_PASSWORD` env variable before first run).

## Security measures
Parameterised SQL (no SQL injection), Jinja2 auto-escaping (no XSS), CSRF tokens, bcrypt, HttpOnly/SameSite cookies,
CSP + X-Frame-Options headers, input validation, role-based authorisation.

## Structure
`app.py` routes/DB/security - `analyzer.py` detection rules - `templates/` HTML - `static/` CSS - `screenshots/`
