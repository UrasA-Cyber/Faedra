import unittest
from fastapi.testclient import TestClient
from api_server import app

class DesktopConsoleTests(unittest.TestCase):
    def test_desktop_console_serves_responsive_ui(self):
        with TestClient(app) as client:
            response = client.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn('FAEDRA', response.text)
        self.assertIn('Authorized Assessment', response.text)
        self.assertIn('viewport', response.text)

if __name__ == '__main__':
    unittest.main()
