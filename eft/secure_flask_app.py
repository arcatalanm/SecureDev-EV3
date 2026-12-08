import os
import sqlite3
import secrets
from contextlib import closing
from datetime import timedelta

import time

from flask import g, Response

from prometheus_client import (
    Counter, Histogram, generate_latest,
    CONTENT_TYPE_LATEST
)
from flask import (
    Flask, request, render_template_string,
    session, redirect, url_for, abort
)


from werkzeug.security import check_password_hash

app = Flask(__name__)

app.config.update(
    SECRET_KEY=os.environ["SECRET_KEY"],
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS_ENABLED") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=16384
)


def get_db_connection():
    db_path = os.environ.get("DATABASE_PATH", "example.db")
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def validate_csrf():
    if request.method == "POST":
        expected = session.get("csrf_token", "")
        received = request.form.get("csrf_token", "")

        if not expected or not secrets.compare_digest(
            expected, received
        ):
            abort(400, "Token CSRF invalido")


@app.after_request
def security_headers(response):
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self'"
    )

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000"
        )

    return response


@app.route("/")
def index():
    return render_template_string("""
        <h1>SecureDev - EFT</h1>
        <p>Aplicacion de desarrollo seguro</p>
        <a href="{{ url_for('login') }}">Iniciar sesion</a>
    """)


@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            abort(400, "Campos obligatorios")

        if len(username) > 100 or len(password) > 256:
            abort(400, "Entrada invalida")

        with closing(get_db_connection()) as conn:
            user = conn.execute(
                "SELECT id, password FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        if user and check_password_hash(
            user["password"], password
        ):
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True

            app.logger.info("Inicio de sesion exitoso")

            return redirect(url_for("dashboard"))

        app.logger.warning("Inicio de sesion rechazado")
        error = "Credenciales incorrectas"

    return render_template_string("""
        <h1>Iniciar sesion</h1>

        {% if error %}
            <p>{{ error }}</p>
        {% endif %}

        <form method="post">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <label>Usuario</label>
            <input type="text" name="username" required>

            <label>Contrasena</label>
            <input type="password" name="password" required>

            <button type="submit">Ingresar</button>
        </form>
    """, error=error), 401 if error else 200


@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    with closing(get_db_connection()) as conn:

        user = conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        comments = conn.execute(
            "SELECT comment FROM comments WHERE user_id = ?",
            (user["id"],)
        ).fetchall()

    return render_template_string("""
        <h1>Bienvenido, {{ user['username'] }}</h1>

        {% if user['role'] == 'admin' %}
            <a href="{{ url_for('admin') }}">
                Panel de administracion
            </a>
        {% endif %}

        <h2>Publicar comentario</h2>

        <form action="{{ url_for('submit_comment') }}"
              method="post">

            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <textarea name="comment"
                      maxlength="500" required></textarea>

            <button type="submit">Publicar</button>
        </form>

        <h2>Mis comentarios</h2>

        <ul>
            {% for comment in comments %}
                <li>{{ comment['comment'] }}</li>
            {% endfor %}
        </ul>

        <form action="{{ url_for('logout') }}" method="post">
            <input type="hidden" name="csrf_token"
                   value="{{ csrf_token() }}">

            <button type="submit">Cerrar sesion</button>
        </form>
    """, user=user, comments=comments)


@app.route("/submit_comment", methods=["POST"])
def submit_comment():

    if "user_id" not in session:
        return redirect(url_for("login"))

    comment = request.form.get("comment", "").strip()

    if not comment or len(comment) > 500:
        abort(400, "Comentario invalido")

    with closing(get_db_connection()) as conn:

        user = conn.execute(
            "SELECT id FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            abort(401)

        conn.execute(
            "INSERT INTO comments (user_id, comment) VALUES (?, ?)",
            (user["id"], comment)
        )

        conn.commit()

    app.logger.info("Comentario registrado")

    return redirect(url_for("dashboard"))


@app.route("/admin")
def admin():

    if "user_id" not in session:
        return redirect(url_for("login"))

    with closing(get_db_connection()) as conn:
        user = conn.execute(
            "SELECT role FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()

    if user is None or user["role"] != "admin":
        app.logger.warning("Acceso administrativo rechazado")
        abort(403)

    return render_template_string("""
        <h1>Panel de administracion</h1>
        <p>Acceso autorizado</p>
        <a href="{{ url_for('dashboard') }}">Volver</a>
    """)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=False)
