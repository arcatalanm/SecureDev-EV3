import unittest
from vulnerable_xss_flask import app

class SecurityTests(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()

    def test_normal_input(self):
        response = self.client.get('/?input=SecureDev')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'SecureDev', response.data)

    def test_xss_prevention(self):
        response = self.client.get(
            '/', query_string={'input': '<b>Prueba</b>'}
        )
        self.assertNotIn(b'<b>Prueba</b>', response.data)
        self.assertIn(b'&lt;b&gt;Prueba&lt;/b&gt;', response.data)

    def test_security_headers(self):
        response = self.client.get('/')
        self.assertEqual(response.headers['X-Frame-Options'], 'DENY')
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertIn('Content-Security-Policy', response.headers)

if __name__ == '__main__':
    unittest.main()
