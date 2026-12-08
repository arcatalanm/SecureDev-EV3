import sqlite3
import os
from contextlib import closing
from werkzeug.security import generate_password_hash


def create_database():
    admin_password = os.environ.get("ADMIN_PASSWORD")
    user_password = os.environ.get("USER_PASSWORD")

    if not admin_password or not user_password:
        raise RuntimeError("Faltan las variables de contrasena")

    if min(len(admin_password), len(user_password)) < 12:
        raise ValueError("Las contrasenas deben tener al menos 12 caracteres")

    if admin_password == user_password:
        raise ValueError("Las contrasenas deben ser diferentes")

    db_path = os.environ.get("DATABASE_PATH", "example.db")

    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'user'))
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                comment TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        for username, password, role in [
            ("admin", admin_password, "admin"),
            ("user", user_password, "user")
        ]:
            conn.execute("""
                INSERT INTO users (username, password, role)
                VALUES (?, ?, ?)
                ON CONFLICT(username) DO NOTHING
            """, (username, generate_password_hash(password), role))

        conn.commit()

    print("Base de datos inicializada correctamente")


if __name__ == "__main__":
    create_database()
