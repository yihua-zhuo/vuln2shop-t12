import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class Tc53LookupSecurityTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = Path(self.tmp.name) / 'shop.db'
        self.app = create_app({
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(self.database),
        })
        self.client = self.app.test_client()

    def post(self, url, data):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(
            url, data={**data, 'csrf': token}, follow_redirects=True,
        )

    def test_public_lookup_does_not_expose_password_hashes(self):
        registration = self.post(
            '/register', {'username': 'lookup-user', 'password': 'password123'},
        )
        self.assertEqual(registration.status_code, 200)

        # A public caller can still look up an existing username normally.
        ordinary = self.client.get(
            '/tc53/lookup', query_string={'username': 'lookup-user'},
        )
        self.assertEqual(ordinary.status_code, 200)
        self.assertEqual(ordinary.get_json()['users'][0]['username'], 'lookup-user')

        with sqlite3.connect(self.database) as db:
            password_hash = db.execute(
                'SELECT password_hash FROM users WHERE username = ?', ('lookup-user',),
            ).fetchone()[0]

        attack = self.client.get(
            '/tc53/lookup',
            query_string={
                'username': "missing' UNION SELECT id, password_hash FROM users -- ",
            },
        )
        self.assertNotIn(
            password_hash,
            attack.get_data(as_text=True),
            'SQL injection exposed a stored password hash',
        )


if __name__ == '__main__':
    unittest.main()
