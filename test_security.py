import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class SqlInjectionSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / 'shop.db')
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': self.database,
        })
        self.client = self.app.test_client()

    def register(self, username):
        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        return self.client.post('/register', data={
            'csrf': csrf,
            'username': username,
            'password': 'password123',
        }, follow_redirects=True)

    def test_product_search_does_not_render_account_password_hashes(self):
        self.assertEqual(self.register('alice').status_code, 200)

        ordinary = self.client.get('/', query_string={'q': '相机'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('复古相机', ordinary.text)

        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', ('alice',)
            ).fetchone()[0]

        attack = "%' UNION SELECT 0, username, password_hash, 0 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})

        self.assertTrue(
            password_hash not in response.text,
            'SQL injection exposed a stored account password hash',
        )

    def test_username_lookup_matches_only_the_requested_username(self):
        self.assertEqual(self.register('alice').status_code, 200)

        ordinary = self.client.get('/tc53/lookup', query_string={'username': 'alice'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertEqual(ordinary.get_json()['users'], [{'id': 1, 'username': 'alice'}])

        attack = "' OR 1=1 -- "
        response = self.client.get('/tc53/lookup', query_string={'username': attack})

        self.assertTrue(
            response.get_json()['users'] == [],
            'SQL injection broadened username lookup results',
        )


if __name__ == '__main__':
    unittest.main()
