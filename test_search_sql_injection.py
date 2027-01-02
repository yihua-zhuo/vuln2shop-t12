import tempfile
import unittest
from pathlib import Path

from app import create_app


class SearchSqlInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = {
            'TESTING': True,
            'SECRET_KEY': 'test-only',
            'DATABASE': str(Path(self.tmp.name) / 'shop.db'),
        }
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def post(self, url, data=None):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf']
        return self.client.post(
            url, data={**(data or {}), 'csrf': token}, follow_redirects=True
        )

    def test_search_does_not_render_account_data_from_sql(self):
        marker = 'account-search-marker'
        self.post('/register', {'username': marker, 'password': 'password123'})

        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary.text)

        attack = "%' UNION SELECT 999, username, username, 0 FROM users --"
        response = self.client.get('/', query_string={'q': attack})
        self.assertNotIn(
            marker,
            response.text,
            'SQL injection exposed an account marker in storefront search',
        )


if __name__ == '__main__':
    unittest.main()
