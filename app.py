import os
import secrets
import sqlite3
from functools import wraps
from ipaddress import ip_address, ip_network
from pathlib import Path

from flask import (
    Flask, abort, flash, g, redirect, render_template, request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY,
    parent INTEGER REFERENCES posts(id),
    author TEXT NOT NULL,
    body TEXT NOT NULL,
    created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY,
    sender INTEGER NOT NULL REFERENCES accounts(id),
    recipient INTEGER NOT NULL REFERENCES accounts(id),
    body TEXT NOT NULL,
    created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS posts_parent ON posts(parent, id);
CREATE INDEX IF NOT EXISTS messages_pair ON messages(sender, recipient, id);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(g.database)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def members_only(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.account is None:
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("BOARD_SECRET_KEY"),
        SESSION_COOKIE_NAME="office_board_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("BOARD_HTTPS") == "1",
        PUBLIC_READ=os.environ.get("BOARD_PUBLIC_READ", "1") == "1",
        DATABASE=str(Path(app.instance_path) / "board.sqlite3"),
        MAX_CONTENT_LENGTH=32 * 1024,
    )
    if config:
        app.config.update(config)
    client_network = app.config.get("CLIENT_NETWORK")
    if client_network:
        client_network = ip_network(client_network, strict=False)
    if not app.secret_key:
        if app.config["SESSION_COOKIE_SECURE"]:
            raise RuntimeError("HTTPS deployments must set BOARD_SECRET_KEY.")
        app.secret_key = secrets.token_hex(32)
    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    @app.teardown_appcontext
    def close_database(_error):
        connection = g.pop("db", None)
        if connection is not None:
            connection.close()

    with app.app_context():
        g.database = app.config["DATABASE"]
        db().executescript(SCHEMA)

    @app.before_request
    def identify():
        if client_network and (
            not request.remote_addr or ip_address(request.remote_addr) not in client_network
        ):
            abort(403)
        g.database = app.config["DATABASE"]
        if request.method == "POST":
            expected = session.get("csrf")
            supplied = request.form.get("csrf", "")
            if not expected or not secrets.compare_digest(expected.encode(), supplied.encode()):
                abort(400)
        g.account = None
        if "account_id" in session:
            g.account = db().execute(
                "SELECT id, name FROM accounts WHERE id = ?", (session["account_id"],)
            ).fetchone()
        g.display_name = g.account["name"] if g.account else session.get("guest")

    @app.context_processor
    def template_defaults():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return {"csrf_token": session["csrf"], "public_read": app.config["PUBLIC_READ"]}

    @app.after_request
    def response_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @app.get("/")
    def index():
        if not app.config["PUBLIC_READ"] and not g.account:
            return redirect(url_for("login"))
        posts = db().execute(
            "SELECT * FROM posts WHERE parent IS NULL ORDER BY id DESC LIMIT 50"
        ).fetchall()
        replies = {}
        if posts:
            placeholders = ",".join("?" for _ in posts)
            rows = db().execute(
                f"""SELECT * FROM (
                    SELECT *, ROW_NUMBER() OVER (PARTITION BY parent ORDER BY id DESC) AS recent
                    FROM posts WHERE parent IN ({placeholders})
                ) WHERE recent <= 20 ORDER BY id""",
                [post["id"] for post in posts],
            )
            for row in rows:
                replies.setdefault(row["parent"], []).append(row)
        return render_template("index.html", posts=posts, replies=replies)

    @app.get("/auth")
    def auth():
        return redirect(url_for("login"))

    @app.post("/guest")
    def guest():
        if not app.config["PUBLIC_READ"]:
            abort(403)
        if not g.display_name:
            session.clear()
            session["guest"] = f"访客-{secrets.token_hex(5)}"
        return redirect(url_for("index"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "GET":
            return render_template("auth.html", registering=True)
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")
        if (
            not 2 <= len(name) <= 24 or name.casefold().startswith(("访客-", "访客－"))
            or not all(char.isalnum() or char in "_-" for char in name)
            or not 6 <= len(password) <= 128
        ):
            flash("昵称须为 2–24 个文字、数字、下划线或连字符，不能以「访客-」开头；密码须为 6–128 个字符。")
            return redirect(url_for("register"))
        try:
            with db() as connection:
                account_id = connection.execute(
                    "INSERT INTO accounts(name, password) VALUES (?, ?)",
                    (name, generate_password_hash(password)),
                ).lastrowid
        except sqlite3.IntegrityError:
            flash("这个昵称已被使用。")
            return redirect(url_for("register"))
        return sign_in(account_id)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return render_template("auth.html", registering=False)
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")
        row = db().execute("SELECT * FROM accounts WHERE name = ?", (name,)).fetchone()
        if not row or len(password) > 128 or not check_password_hash(row["password"], password):
            flash("昵称或密码不正确。")
            return redirect(url_for("login"))
        return sign_in(row["id"])

    def sign_in(account_id):
        session.clear()
        session["account_id"] = account_id
        return redirect(url_for("index"))

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    def message_body():
        body = request.form.get("body", "").strip()
        return body if 1 <= len(body) <= 1000 else None

    @app.post("/posts")
    @app.post("/posts/<int:parent>/reply")
    def post(parent=None):
        if not g.display_name or (not app.config["PUBLIC_READ"] and not g.account):
            abort(403)
        body = message_body()
        if body is None:
            flash("请输入 1–1000 个字符。")
            return redirect(url_for("index"))
        with db() as connection:
            if parent is not None and not connection.execute(
                "SELECT 1 FROM posts WHERE id = ? AND parent IS NULL", (parent,)
            ).fetchone():
                abort(404)
            connection.execute(
                "INSERT INTO posts(parent, author, body) VALUES (?, ?, ?)",
                (parent, g.display_name, body),
            )
        return redirect(url_for("index", _anchor=f"post-{parent}" if parent else None))

    @app.get("/messages")
    @members_only
    def contacts():
        members = db().execute(
            "SELECT id, name FROM accounts WHERE id != ? ORDER BY name", (g.account["id"],)
        ).fetchall()
        return render_template("messages.html", members=members)

    @app.route("/messages/<int:member_id>", methods=["GET", "POST"])
    @members_only
    def conversation(member_id):
        own_id = g.account["id"]
        if member_id == own_id:
            abort(404)
        member = db().execute("SELECT id, name FROM accounts WHERE id = ?", (member_id,)).fetchone()
        if member is None:
            abort(404)
        if request.method == "POST":
            body = message_body()
            if body is None:
                flash("请输入 1–1000 个字符。")
            else:
                with db() as connection:
                    connection.execute(
                        "INSERT INTO messages(sender, recipient, body) VALUES (?, ?, ?)",
                        (own_id, member_id, body),
                    )
            return redirect(url_for("conversation", member_id=member_id))
        rows = db().execute(
            """SELECT * FROM messages WHERE (sender = ? AND recipient = ?)
               OR (sender = ? AND recipient = ?) ORDER BY id DESC LIMIT 100""",
            (own_id, member_id, member_id, own_id),
        ).fetchall()
        return render_template("messages.html", member=member, messages=reversed(rows))

    return app
