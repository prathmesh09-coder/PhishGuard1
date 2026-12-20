"""PhishGuard - Flask web app for phishing detection."""
import os
import sqlite3
import secrets
import functools
from datetime import datetime
import bcrypt
from flask import (Flask, g, render_template, request, redirect, url_for,
                   session, flash, abort)
from analyzer import analyze_url, analyze_email

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "phishguard.db")

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash BLOB NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        kind TEXT NOT NULL,
        input TEXT NOT NULL,
        score INTEGER NOT NULL,
        level TEXT NOT NULL,
        details TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id));
    """)
    if not db.execute("SELECT 1 FROM users WHERE username='admin'").fetchone():
        pw = os.environ.get("ADMIN_PASSWORD", "Admin@12345")
        db.execute("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                   ("admin", bcrypt.hashpw(pw.encode(), bcrypt.gensalt()), "admin", now()))
    db.commit()
    db.close()


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------- CSRF ----------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("_csrf", ""), session.get("_csrf", "x")):
            abort(400, "Invalid CSRF token")


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self'"
    return resp


# ---------- auth helpers ----------
def login_required(f):
    @functools.wraps(f)
    def wrap(*a, **k):
        if "uid" not in session:
            return redirect(url_for("login"))
        return f(*a, **k)
    return wrap


def admin_required(f):
    @functools.wraps(f)
    @login_required
    def wrap(*a, **k):
        if session.get("role") != "admin":
            abort(403)
        return f(*a, **k)
    return wrap


def strong_password(pw):
    return (len(pw) >= 8 and any(c.isupper() for c in pw) and any(c.islower() for c in pw)
            and any(c.isdigit() for c in pw))


# ---------- routes ----------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        if not (3 <= len(u) <= 30) or not u.replace("_", "").isalnum():
            flash("Username must be 3-30 letters/digits/underscore.", "error")
        elif not strong_password(p):
            flash("Password needs 8+ chars with upper, lower and a digit.", "error")
        else:
            try:
                get_db().execute(
                    "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                    (u, bcrypt.hashpw(p.encode(), bcrypt.gensalt()), now()))
                get_db().commit()
                flash("Account created. Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username already taken.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        row = get_db().execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
        if row and bcrypt.checkpw(p.encode(), row["password_hash"]):
            session.clear()
            session.update(uid=row["id"], username=row["username"], role=row["role"])
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan():
    result = None
    if request.method == "POST":
        kind = request.form.get("kind", "url")
        data = request.form.get("data", "").strip()[:5000]
        if not data:
            flash("Please enter something to scan.", "error")
        else:
            fn = analyze_email if kind == "email" else analyze_url
            kind = "email" if kind == "email" else "url"
            score, level, findings = fn(data)
            details = "\n".join(f"{t} (+{w})" if w else t for t, w in findings)
            get_db().execute(
                "INSERT INTO scans(user_id,kind,input,score,level,details,created_at) VALUES(?,?,?,?,?,?,?)",
                (session["uid"], kind, data, score, level, details, now()))
            get_db().commit()
            result = dict(kind=kind, input=data, score=score, level=level, findings=findings)
    return render_template("scan.html", result=result)


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    scans = db.execute("SELECT * FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 50",
                       (session["uid"],)).fetchall()
    stats = {r["level"]: r["c"] for r in db.execute(
        "SELECT level, COUNT(*) c FROM scans WHERE user_id=? GROUP BY level", (session["uid"],))}
    return render_template("dashboard.html", scans=scans, stats=stats)


@app.route("/admin")
@admin_required
def admin():
    db = get_db()
    users = db.execute("""SELECT u.id,u.username,u.role,u.created_at,COUNT(s.id) scans
                          FROM users u LEFT JOIN scans s ON s.user_id=u.id GROUP BY u.id""").fetchall()
    recent = db.execute("""SELECT s.*,u.username FROM scans s JOIN users u ON u.id=s.user_id
                           ORDER BY s.id DESC LIMIT 20""").fetchall()
    return render_template("admin.html", users=users, recent=recent)


@app.errorhandler(403)
def forbidden(_):
    return render_template("error.html", msg="403 - Admins only"), 403


if __name__ == "__main__":
    init_db()
    app.run(debug=False, port=5000)
