"""A module that declares its types gets the indicator classify() cleaned (#397)."""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from commands import cmdutils  # noqa: E402
import test_command_output_safety as harness  # noqa: E402

IP_ONLY = {'accepts': [cmdutils.IP]}
MANY = {'accepts': [cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL, cmdutils.SHA256, cmdutils.CVE]}


class ParamsForTests(unittest.TestCase):
    def test_a_defanged_indicator_is_handed_over_clean(self):
        for typed, clean in (('8[.]8[.]8[.]8', '8.8.8.8'),
                             ('hxxp://example[.]com/a', 'http://example.com/a'),
                             ('Example[.]COM', 'example.com'),
                             ('A' * 64, 'a' * 64),
                             ('cve-2024-3094', 'CVE-2024-3094')):
            with self.subTest(typed=typed):
                self.assertEqual(cmdutils.params_for(MANY, [typed]), [clean])

    def test_the_other_arguments_stay_as_typed(self):
        self.assertEqual(cmdutils.params_for(MANY, ['8[.]8[.]8[.]8', 'Verbose', '10']), ['8.8.8.8', 'Verbose', '10'])

    def test_the_callers_list_is_not_changed(self):
        typed = ['8[.]8[.]8[.]8']
        cmdutils.params_for(MANY, typed)
        self.assertEqual(typed, ['8[.]8[.]8[.]8'])

    def test_a_module_that_declares_nothing_gets_the_text_as_typed(self):
        for entry in ({}, {'accepts': None}, {'accepts': []}, None):
            self.assertEqual(cmdutils.params_for(entry, ['8[.]8[.]8[.]8']), ['8[.]8[.]8[.]8'])

    def test_a_type_the_module_did_not_declare_is_left_alone(self):
        self.assertEqual(cmdutils.params_for(IP_ONLY, ['Example[.]COM']), ['Example[.]COM'])
        self.assertEqual(cmdutils.params_for(IP_ONLY, ['Group', 'Conti']), ['Group', 'Conti'])

    def test_no_arguments(self):
        self.assertEqual(cmdutils.params_for(MANY, []), [])


class DispatchTests(unittest.TestCase):
    def test_the_dispatcher_uses_it(self):
        source = (REPO_ROOT / 'matterbot.py').read_text()
        self.assertIn('cmdutils.params_for(self.commands[module], params)', source)

    def test_ipinfo_asks_about_the_address_and_not_the_brackets(self):
        with harness._isolated(REPO_ROOT) as wire:
            command = importlib.import_module('commands.ipinfo.command')
            harness._set_keys(command.settings)
            entry = {'accepts': harness_cmdutils().declared(command.process)['accepts']}
            params = harness_cmdutils().params_for(entry, ['8[.]8[.]8[.]8'])
            wire.calls, wire.status, wire.payload, wire.raise_exc = [], 200, {'ip': '8.8.8.8'}, None
            command.process('@ipinfo', 'soc', 'alice', params, [], None)
            self.assertTrue(wire.calls)
            self.assertIn('/8.8.8.8', wire.calls[0]['url'])
            self.assertNotIn('%5B', wire.calls[0]['url'])


def harness_cmdutils():
    return importlib.import_module('commands.cmdutils')


if __name__ == '__main__':
    unittest.main()
