import os
import tempfile
import unittest
import secrets

# Entorno independiente para las pruebas
temp_db = tempfile.TemporaryDirectory()

os.environ["DATABASE_PATH"] = os.path.join(
    temp_db.name, "test.db"
)
os.environ["SECRET_KEY"] = secrets.token_hex(32)
os.environ["ADMIN_PASSWORD"] = secrets.token_urlsafe(24)
os.environ["USER_PASSWORD"] = secrets.token_urlsafe(24)
os.environ["HTTPS_ENABLED"] = "0"

from create_db import create_database
from secure_flask_app import app


class SecurityTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        create_database()
        app.config["TESTING"] = True

    def setUp(self):
        self.client = app.test_client()

    def get_csrf_token(self):
        with self.client.session_transaction() as session:
            return session.get("csrf_token")

    def login(self, username, password):
        self.client.get("/login")

        return self.client.post("/login", data={
            "username": username,
            "password": password,
            "csrf_token": self.get_csrf_token()
        })

    def test_01_home(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_02_valid_login(self):
        response = self.login(
            "user", os.environ["USER_PASSWORD"]
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.location.endswith("/dashboard")
        )

    def test_03_invalid_login(self):
        response = self.login(
            "user", "incorrect-password"
        )
        self.assertEqual(response.status_code, 401)

    def test_04_csrf_protection(self):
        response = self.client.post("/login", data={
            "username": "user",
            "password": os.environ["USER_PASSWORD"]
        })
        self.assertEqual(response.status_code, 400)

    def test_05_admin_authorized(self):
        self.login(
            "admin", os.environ["ADMIN_PASSWORD"]
        )
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 200)

    def test_06_admin_forbidden(self):
        self.login(
            "user", os.environ["USER_PASSWORD"]
        )
        response = self.client.get("/admin")
        self.assertEqual(response.status_code, 403)

    def test_07_security_headers(self):
        response = self.client.get("/")
        self.assertEqual(
            response.headers["X-Frame-Options"],
            "DENY"
        )
        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff"
        )
        self.assertIn(
            "Content-Security-Policy", response.headers
        )

    def test_08_logout(self):
        self.login(
            "user", os.environ["USER_PASSWORD"]
        )
        self.client.get("/dashboard")

        self.client.post("/logout", data={
            "csrf_token": self.get_csrf_token()
        })

        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.location.endswith("/login")
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
