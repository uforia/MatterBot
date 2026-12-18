"""vulncheck asks VulnCheck's v3 indexes for a CVE and shows it as one record.

The answers are shaped as VulnCheck's OpenAPI spec (https://api.vulncheck.com/v3/openapi)
gives them: an index is `/index/{name}` searched with `?cve=`, its `data` the
matching records; `vulncheck-nvd2` holds NVD 2.0 records, and `exploits` one
ExploitV3Result per CVE whose `counts` hold the number of exploits.
"""

import contextlib
import importlib
import io
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

CVE = 'CVE-2021-44228'
CONFIGURED = {'APIURL': {'vulncheck': {'url': 'https://api.vulncheck.com/v3/', 'key': 'probe-token'}}}


def _nvd(score=10.0, **extra):
    record = {'id': CVE, 'descriptions': [{'lang': 'es', 'value': 'Otra'}, {'lang': 'en', 'value': 'Log4Shell'}],
              'metrics': {'cvssMetricV31': [{'cvssData': {'baseScore': score, 'baseSeverity': 'CRITICAL',
                                                           'vectorString': 'CVSS:3.1/AV:N'}}],
                          'cvssMetricV2': [{'cvssData': {'baseScore': 9.3}}]},
              'weaknesses': [{'description': [{'value': 'NVD-CWE-Other'}, {'value': 'CWE-502'}]}]}
    record.update(extra)
    return {'_meta': {'total_documents': 1}, 'data': [record]}


EXPLOITS = {'_meta': {'total_documents': 1}, 'data': [{
    'id': CVE, 'inKEV': True, 'inVCKEV': False, 'reported_exploited': True, 'max_exploit_maturity': 'weaponized',
    'counts': {'exploits': 37, 'threat_actors': 12, 'ransomware_families': 0, 'botnets': 5},
    'epss': {'epss_score': 0.97, 'epss_percentile': 0.99}}]}


class Answer(object):
    def __init__(self, status, payload):
        self.status_code, self.payload = status, payload

    def json(self):
        if isinstance(self.payload, str):
            raise ValueError('not JSON')
        return json.loads(json.dumps(self.payload))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _run(params, answers, settings=CONFIGURED, raises=None):
    """process(params) with each index answering (status, payload) from `answers` by its name.

    Returns (reply text, the reply, [(index, params, kwargs)] of the requests)."""
    sent = []
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.vulncheck.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        requests = sys.modules['requests']

        def get(url, params=None, **kwargs):
            index = url.split('/index/', 1)[1]
            sent.append((index, params, kwargs))
            if raises:
                raise getattr(requests, raises)('refused')
            return Answer(*answers.get(index, (200, {'_meta': {'total_documents': 0}, 'data': []})))
        requests.get = get
        with contextlib.redirect_stdout(io.StringIO()):
            reply = command.process('@vulncheck', 'soc', 'alice', list(params), [], None)
    return '\n'.join(m['text'] for m in to_legacy(reply)['messages']), reply, sent


class UsageTests(unittest.TestCase):
    def test_no_or_a_malformed_cve_is_not_sent(self):
        self.assertEqual(_run([], {})[0], 'Please give a CVE ID, such as `CVE-2021-44228`.')
        text, _, sent = _run(['CVE-2021`x'], {})
        self.assertEqual(text, 'VulnCheck: `CVE-2021 x` is not a valid CVE identifier (expected `CVE-YYYY-NNNN+`).')
        self.assertEqual(sent, [])

    def test_the_placeholder_key_is_refused(self):
        settings = {'APIURL': {'vulncheck': {'url': 'https://api.vulncheck.com/v3/', 'key': '<your-vulncheck-api-token-here>'}}}
        text, _, sent = _run([CVE], {}, settings=settings)
        self.assertTrue(text.startswith('VulnCheck is not configured.'), text)
        self.assertEqual(sent, [])

    def test_an_index_is_searched_with_the_cve_as_a_parameter(self):
        _, _, sent = _run(['cve-2021-44228'], {'vulncheck-nvd2': (200, _nvd()), 'exploits': (200, EXPLOITS)})
        self.assertEqual([(index, params) for index, params, _ in sent],
                         [('vulncheck-nvd2', {'cve': CVE}), ('exploits', {'cve': CVE})])
        self.assertEqual(sent[0][2]['headers']['Authorization'], 'Bearer probe-token')
        self.assertIs(sent[0][2]['allow_redirects'], False)


class RecordTests(unittest.TestCase):
    def test_the_record_and_its_exploitation(self):
        text, reply, _ = _run([CVE], {'vulncheck-nvd2': (200, _nvd()), 'exploits': (200, EXPLOITS)})
        for expected in ('| **Description** | `Log4Shell` |', '| **CVSS v3.1** | `10.0 / CRITICAL` |',
                         '| **Weakness** | `CWE-502` |', '| ***Exploitation*** |  |', '| **Known exploits** | `37` |',
                         '| **In CISA KEV** | `yes` |', '| **In VulnCheck KEV** | `no` |',
                         '| **Ransomware families** | `0` |', '| **EPSS** | `0.97 (percentile 0.99)` |'):
            self.assertIn(expected, text)
        self.assertEqual(reply['responses'][0]['tone'], 'danger')

    def test_reported_exploitation_alone_is_danger(self):
        _, reply, _ = _run([CVE], {'vulncheck-nvd2': (200, _nvd(5.0)), 'exploits': (200, EXPLOITS)})
        self.assertEqual(reply['responses'][0]['tone'], 'danger')

    def test_a_cve_the_exploits_index_does_not_have_has_none_known(self):
        text, reply, _ = _run([CVE], {'vulncheck-nvd2': (200, _nvd(7.5))})
        self.assertIn('| **Known exploits** | `0` |', text)
        self.assertNotIn('In CISA KEV', text)
        self.assertEqual(reply['responses'][0]['tone'], 'warning')

    def test_an_exploits_index_the_key_may_not_read_is_left_out(self):
        text, reply, _ = _run([CVE], {'vulncheck-nvd2': (200, _nvd(5.0)), 'exploits': (403, {'error': True})})
        self.assertNotIn('Exploitation', text)
        self.assertNotIn('tone', reply['responses'][0])

    def test_a_long_description_is_cut_and_references_are_capped(self):
        refs = [{'url': 'https://example.com/%d' % i} for i in range(3)] + [{'url': 'javascript:alert(1)'}]
        answer = _nvd(descriptions=[{'lang': 'en', 'value': 'x' * 50}], references=[refs[3]] + refs)
        settings = dict(CONFIGURED, MAX_DESC_CHARS=10, MAX_REFERENCES=3)
        text, _, _ = _run([CVE], {'vulncheck-nvd2': (200, answer)}, settings=settings)
        self.assertIn('| **Description** | `xxxxxxxxx…` |', text)
        self.assertIn('[https://example.com/1](https://example.com/1)', text)
        self.assertNotIn('example.com/2', text)
        self.assertNotIn('](javascript', text)


class LookupTests(unittest.TestCase):
    def test_nist_nvd2_when_the_key_may_not_read_vulncheck_nvd2(self):
        text, _, sent = _run([CVE], {'vulncheck-nvd2': (403, {}), 'nist-nvd2': (200, _nvd())})
        self.assertEqual([index for index, _, _ in sent], ['vulncheck-nvd2', 'nist-nvd2', 'exploits'])
        self.assertIn('| **CVSS v3.1** | `10.0 / CRITICAL` |', text)

    def test_no_record_and_no_access(self):
        self.assertEqual(_run([CVE], {})[0], 'VulnCheck: no record for `CVE-2021-44228`.')
        self.assertEqual(_run([CVE], {'vulncheck-nvd2': (404, {}), 'nist-nvd2': (404, {})})[0],
                         'VulnCheck: no record for `CVE-2021-44228`.')
        self.assertTrue(_run([CVE], {'vulncheck-nvd2': (403, {}), 'nist-nvd2': (403, {})})[0]
                        .startswith('VulnCheck: API token does not have access'))

    def test_what_vulncheck_answered_is_said(self):
        self.assertEqual(_run([CVE], {'vulncheck-nvd2': (401, {})})[0], 'VulnCheck: authentication failed — check API token.')
        self.assertEqual(_run([CVE], {'vulncheck-nvd2': (429, {})})[0], 'VulnCheck returned HTTP 429.')
        self.assertEqual(_run([CVE], {'vulncheck-nvd2': (200, ['x'])})[0],
                         'VulnCheck: unrecognised response shape for `CVE-2021-44228`.')
        self.assertEqual(_run([CVE], {'vulncheck-nvd2': (200, '<html>')})[0], 'VulnCheck returned a non-JSON response.')
        self.assertEqual(_run([CVE], {}, raises='RequestException')[0],
                         'The VulnCheck lookup failed; see the bot log for details.')


if __name__ == '__main__':
    unittest.main()
