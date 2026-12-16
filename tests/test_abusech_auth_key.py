"""malwarebazaar and urlhaus send their Auth-Key.

abuse.ch answers 401 to a request without the `Auth-Key` header. Both modules
built the header and then posted without it, so every lookup ended in
"Incorrect ... API key or not configured!".
"""

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from test_command_input_handling import _Isolated  # noqa: E402

MD5 = 'd41d8cd98f00b204e9800998ecf8427e'
NOT_FOUND = {'query_status': 'no_results'}
LOOKUPS = {
    'malwarebazaar': [(MD5, 'https://mb-api.abuse.ch/api/v1/')],
    'urlhaus': [
        (MD5, 'https://urlhaus-api.abuse.ch/v1/payload/'),
        ('https://example.com/a', 'https://urlhaus-api.abuse.ch/v1/url/'),
    ],
}


class AuthKeyTests(unittest.TestCase):
    def test_the_key_is_sent_as_the_auth_key_header(self):
        for name, lookups in LOOKUPS.items():
            for typed, endpoint in lookups:
                with self.subTest(module=name, typed=typed):
                    with _Isolated(name) as module:
                        module.wire.payload = NOT_FOUND
                        self.assertEqual(module.run(typed)[1], [endpoint])
                        carried = module.wire.calls[0]['carried']
                    self.assertIn(f'"Auth-Key": "{harness.SENTINEL}"', carried)

    def test_the_form_body_keeps_its_own_content_type(self):
        # A Content-Type header of our own ('text/html' in defaults.py) would mislabel the form data.
        for name, lookups in LOOKUPS.items():
            for typed, _ in lookups:
                with self.subTest(module=name, typed=typed):
                    with _Isolated(name) as module:
                        module.wire.payload = NOT_FOUND
                        module.run(typed)
                        carried = module.wire.calls[0]['carried']
                    self.assertNotIn('Content-Type', carried)

    def test_redirects_are_not_followed(self):
        # `requests` would send the Auth-Key header on to another host.
        # urlhaus asks both its endpoints from one call.
        for name, count in (('malwarebazaar', 1), ('urlhaus', 1)):
            source = (REPO_ROOT / 'commands' / name / 'command.py').read_text()
            self.assertEqual(source.count('requests.post('), count)
            self.assertEqual(source.count('allow_redirects=False'), count)


if __name__ == '__main__':
    unittest.main()
