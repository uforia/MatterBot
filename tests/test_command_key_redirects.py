"""A module that sends its API key in a header of its own does not follow redirects.

On a redirect to another host `requests` drops the `Authorization` header and
nothing else, so a key in `X-OTX-API-KEY`, `x-apikey`, `api-key`, `Key` and the
like is sent on to wherever the `Location` header points.
"""

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_command_input_handling import _Isolated  # noqa: E402

MD5 = 'd41d8cd98f00b204e9800998ecf8427e'

# module -> what a user types after the bind. Each line reaches the API.
LOOKUPS = {
    'abuseipdb': [('8.8.8.8',)],
    'alienvault': [('8.8.8.8',), ('example.com',), (MD5,)],
    'greynoise': [('8.8.8.8',), ('ping',), ('riot', '8.8.8.8')],
    'haveibeenpwned': [('breach', 'Adobe'), ('domain', 'example.com')],
    'hybridanalysis': [(MD5,), ('8.8.8.8',)],
    'leakix': [('8.8.8.8',), ('example.com',)],
    'threatfox': [('8.8.8.8',)],
    'virustotal': [('8.8.8.8',), ('example.com',), (MD5,)],
}


class KeyHeaderRedirectTests(unittest.TestCase):
    def test_no_request_follows_a_redirect(self):
        for name, lookups in LOOKUPS.items():
            for typed in lookups:
                with self.subTest(module=name, typed=typed):
                    with _Isolated(name) as module:
                        module.run(*typed)
                        calls = list(module.wire.calls)
                    self.assertTrue(calls, 'the lookup sent no request, so this checked nothing')
                    following = [call['url'] for call in calls if call['allow_redirects'] is not False]
                    self.assertEqual(following, [])


class MovedEndpointTests(unittest.TestCase):
    """Two defaults pointed at an address that answers 301; with redirects off that would be an error."""

    def test_hibp_breach_default_is_the_v3_endpoint(self):
        with _Isolated('haveibeenpwned') as module:
            self.assertEqual(module.run('breach', 'Adobe')[1], ['https://haveibeenpwned.com/api/v3/breach/Adobe'])

    def test_hybridanalysis_default_is_the_host_without_www(self):
        with _Isolated('hybridanalysis') as module:
            urls = module.run(MD5)[1]
        self.assertTrue(urls)
        for url in urls:
            self.assertTrue(url.startswith('https://hybrid-analysis.com/api/v2/'), url)


if __name__ == '__main__':
    unittest.main()
