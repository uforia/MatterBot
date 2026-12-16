"""macvendors shows the vendor of a MAC address as a card, and replies to every failure."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from answered_lookups import run  # noqa: E402

# macvendors.com's answers, recorded on 2026-12-16: plain text for a known address, JSON for the rest.
RECORDED = 'ICANN, IANA Department'
NOT_FOUND = {'errors': {'detail': 'Not Found'}}
SLOW_DOWN = {'errors': {'message': 'Please slow down your requests or upgrade your plan at https://macvendors.com', 'detail': 'Too Many Requests'}}
URL = 'https://api.macvendors.com/00%3A00%3A5E%3A00%3A53%3A01'


class LookupTests(unittest.TestCase):
    def test_the_recorded_answer(self):
        _, text, asked = run('macvendors', ['00:00:5E:00:53:01'], {'macvendors': (200, RECORDED)})
        self.assertEqual([url for url, _ in asked], [URL])
        self.assertIn('macvendors.com for `00:00:5E:00:53:01`:', text)
        self.assertIn('| **Vendor** | `ICANN, IANA Department` |', text)

    def test_every_way_to_write_it(self):
        for value in ('00-00-5e-00-53-01', '00005E005301', '0000.5E00.5301', '00.00.5E.00.53.01'):
            with self.subTest(value=value):
                self.assertEqual(run('macvendors', [value], {'macvendors': (200, RECORDED)})[2][0][0], URL)


class FailureTests(unittest.TestCase):
    def test_every_answer_gets_a_reply(self):
        for answer, expected in (
                ((404, NOT_FOUND), 'macvendors.com does not know the vendor of `00:00:5E:00:53:01`.'),
                # On main, these two were "Vendor not found".
                ((429, SLOW_DOWN), 'macvendors.com: rate-limited (HTTP 429). Its free API takes about one request a second.'),
                ((500, {}), 'macvendors.com answered HTTP 500 to the lookup of `00:00:5E:00:53:01`.'),
                ((200, ' '), 'macvendors.com sent no vendor for `00:00:5E:00:53:01`.')):
            with self.subTest(answer=answer):
                self.assertEqual(run('macvendors', ['00:00:5E:00:53:01'], {'macvendors': answer})[1], expected)
        # On main, an error from `requests` gave no reply at all.
        self.assertEqual(run('macvendors', ['00:00:5E:00:53:01'], {}, raises='ConnectionError')[1],
                         'The MACVendors lookup failed; see the bot log for details.')

    def test_what_is_not_a_mac_address(self):
        # On main the value was echoed as it was: a backtick ended the code span, and `@here` was a mention.
        self.assertEqual(run('macvendors', ['a`b @here'], {})[1:], ('MACVendors: `ab @here` is not a MAC address.', []))
        for value in ('00:00:5E:00:53', '00:00:5E:00:53:01:02', 'GG:00:5E:00:53:01'):
            with self.subTest(value=value):
                self.assertEqual(run('macvendors', [value], {})[2], [])
        self.assertEqual(run('macvendors', [], {})[1], 'Give `@mac` a MAC address, such as `00:00:5E:00:53:01`.')


if __name__ == '__main__':
    unittest.main()
