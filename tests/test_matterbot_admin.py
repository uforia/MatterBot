"""Tests for matterbot_admin.py: binding a group of modules to a channel, and
the overview of the modules that are not ready to use.

The logic runs on the standard library. What matterbot.py does with it is
checked by reading its source: it cannot be imported without Mattermost.
"""

import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import matterbot_admin
import matterbot_core
from test_matterbot_core import SETTINGS, CommandTree

MATTERBOT = ROOT / 'matterbot.py'


def registry():
    return {
        'crtsh': {'chans': ['soc']},
        'shodan': {'chans': ['debug']},
        'virustotal': {'chans': []},
        'whois': {'chans': ['any']},
    }


PAID = ['shodan', 'virustotal']


class SelectTests(unittest.TestCase):
    def test_a_group_stands_for_its_modules(self):
        self.assertEqual(matterbot_admin.select(['paid'], registry(), PAID)[0], ['shodan', 'virustotal'])
        self.assertEqual(matterbot_admin.select(['free'], registry(), PAID)[0], ['crtsh', 'whois'])
        self.assertEqual(matterbot_admin.select(['all'], registry(), PAID)[0], sorted(registry()))

    def test_the_star_is_the_group_all(self):
        self.assertEqual(matterbot_admin.select(['*'], registry())[0], sorted(registry()))

    def test_groups_and_names_combine(self):
        modules, unknown, empty = matterbot_admin.select(['free', 'Shodan', 'nosuch', 'nosuch'], registry(), PAID)
        self.assertEqual(modules, ['crtsh', 'shodan', 'whois'])
        self.assertEqual(unknown, ['nosuch'])
        self.assertEqual(empty, [])

    def test_with_no_paid_modules_everything_is_free(self):
        modules, _unknown, empty = matterbot_admin.select(['paid'], registry(), None)
        self.assertEqual((modules, empty), ([], ['paid']))
        self.assertEqual(matterbot_admin.select(['free'], registry(), None)[0], sorted(registry()))

    def test_a_group_word_is_never_a_module_name(self):
        commands = dict(registry(), free={'chans': []})
        self.assertEqual(matterbot_admin.select(['free'], commands, ['free'])[0], ['crtsh', 'shodan', 'virustotal', 'whois'])


class RebindTests(unittest.TestCase):
    def test_binding_a_group_adds_the_channel_once(self):
        commands = registry()
        outcome = matterbot_admin.rebind(commands, 'soc', ['free'], True, PAID)
        self.assertEqual(outcome['changed'], ['whois'])
        self.assertEqual(outcome['unchanged'], ['crtsh'])
        self.assertEqual(commands['whois']['chans'], ['any', 'soc'])
        self.assertEqual(commands['crtsh']['chans'], ['soc'])
        self.assertEqual(commands['shodan']['chans'], ['debug'])

    def test_unbinding_a_group_leaves_the_other_channels(self):
        commands = registry()
        matterbot_admin.rebind(commands, 'soc', ['all'], True, PAID)
        outcome = matterbot_admin.rebind(commands, 'soc', ['paid'], False, PAID)
        self.assertEqual(outcome['changed'], ['shodan', 'virustotal'])
        self.assertEqual(commands['shodan']['chans'], ['debug'])
        self.assertEqual(commands['crtsh']['chans'], ['soc'])

    def test_an_unknown_name_changes_nothing(self):
        commands = registry()
        outcome = matterbot_admin.rebind(commands, 'soc', ['nosuch'], True, PAID)
        self.assertEqual(outcome, {'changed': [], 'unchanged': [], 'unknown': ['nosuch'], 'empty': []})
        self.assertEqual(commands, registry())

    def test_the_answer_is_one_message(self):
        outcome = matterbot_admin.rebind(registry(), 'soc', ['free', 'nosuch'], True, PAID)
        text = matterbot_admin.rebind_text(outcome, True, 'SOC')
        self.assertIn('Now available in the `SOC` channel: `whois`.', text)
        self.assertIn('Already available there: `crtsh`.', text)
        self.assertIn('Not loaded: `nosuch`.', text)
        self.assertNotIn('shodan', text)

    def test_an_empty_paid_group_points_at_the_configuration(self):
        outcome = matterbot_admin.rebind(registry(), 'soc', ['paid'], False, [])
        self.assertIn('`MCP.paid_modules`', matterbot_admin.rebind_text(outcome, False, 'SOC'))

    def test_a_long_list_is_counted(self):
        outcome = matterbot_admin.rebind(registry(), 'new', ['all'], True)
        self.assertIn('(4)', matterbot_admin.rebind_text(outcome, True, 'New'))

    def test_what_a_person_typed_cannot_break_the_message(self):
        outcome = matterbot_admin.rebind(registry(), 'soc', ['`|@all'], True)
        text = matterbot_admin.rebind_text(outcome, True, 'So|c')
        self.assertNotIn('|', text)
        self.assertIn('`@all`', text)


class UnsetSettingsTests(unittest.TestCase):
    def test_a_placeholder_is_named_not_shown(self):
        placeholders, empty = matterbot_admin.unset_settings(
            {'APIURL': {'x': {'url': 'https://api.example', 'key': '<your-api-key-here>'}}})
        self.assertEqual((placeholders, empty), (['APIURL.x.key'], []))

    def test_a_list_of_keys_is_one_setting(self):
        placeholders, empty = matterbot_admin.unset_settings(
            {'APIURL': {'x': {'key': ['real-key', '<another-api-key>', '<yet-another-...>']}}})
        self.assertEqual((placeholders, empty), (['APIURL.x.key'], []))

    def test_a_placeholder_inside_a_value(self):
        self.assertEqual(matterbot_admin.unset_settings({'URL': 'https://<your-host>/api/v1'})[0], ['URL'])

    def test_a_credential_without_a_value_is_empty_not_a_placeholder(self):
        placeholders, empty = matterbot_admin.unset_settings(
            {'APIURL': {'x': {'key': None}, 'y': {'key': ''}, 'z': {'key': []}}, 'NOTE': None, 'APIKEY': ''})
        self.assertEqual(placeholders, [])
        self.assertEqual(empty, ['APIURL.x.key', 'APIURL.y.key', 'APIURL.z.key', 'APIKEY'])

    def test_a_filled_in_setting_is_neither(self):
        self.assertEqual(matterbot_admin.unset_settings(
            {'APIURL': {'x': {'key': 'abc123', 'url': 'https://api.example/<id>/x'}}, 'ENTRIES': 10}), ([], []))

    def test_help_and_html_are_not_settings_to_fill_in(self):
        self.assertEqual(matterbot_admin.unset_settings({
            'HELP': {'DEFAULT': {'args': '<ip address>', 'desc': 'x'}},
            'BREAK': '<!-- page break -->', 'CLOSE': '</div>', '_private': '<your-x>'}), ([], []))

    def test_no_settings_at_all(self):
        self.assertEqual(matterbot_admin.unset_settings(None), ([], []))

    def test_the_defaults_in_this_repository(self):
        """The rule against the real modules: a module that ships a placeholder is
        found, one that needs no key is not."""
        def defaults(module):
            spec = importlib.util.spec_from_file_location(
                f'_defaults_{module}', ROOT / 'commands' / module / 'defaults.py')
            loaded = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(loaded)
            return vars(loaded)
        self.assertEqual(matterbot_admin.unset_settings(defaults('shodan')), (['APIURL.shodan.key'], []))
        self.assertEqual(matterbot_admin.unset_settings(defaults('haveibeenpwned')), (['APIURL.hibp.key'], []))
        self.assertEqual(matterbot_admin.unset_settings(defaults('abuseipdb')), ([], ['APIURL.abuseipdb.key']))
        self.assertEqual(matterbot_admin.unset_settings(defaults('crtsh')), ([], []))


class StatusTests(unittest.TestCase):
    SETTINGS = {
        'crtsh': {'APIURL': {'crtsh': {'url': 'https://crt.sh'}}},
        'shodan': {'APIURL': {'shodan': {'key': ['<your-api-key-here>']}}},
        'virustotal': {'APIURL': {'virustotal': {'key': 'real'}}},
        'whois': {'APIURL': {'whois': {'key': None}}},
    }

    def rows(self, joined=('soc',)):
        return matterbot_admin.module_status(registry(), self.SETTINGS.get, joined=joined, paid=PAID)

    def test_each_module_gets_its_state(self):
        rows = {row.module: row for row in self.rows()}
        self.assertFalse(rows['crtsh'].attention)
        self.assertEqual(rows['shodan'].placeholders, ['APIURL.shodan.key'])
        self.assertEqual(rows['shodan'].missing, ['debug'])
        self.assertFalse(rows['shodan'].reachable)
        self.assertEqual(rows['shodan'].group, 'paid')
        self.assertFalse(rows['virustotal'].reachable)      # bound to no channel
        self.assertTrue(rows['whois'].reachable)            # `any`
        self.assertFalse(rows['whois'].attention)
        self.assertEqual(rows['whois'].empty, ['APIURL.whois.key'])

    def test_without_the_channel_list_no_channel_is_called_missing(self):
        rows = {row.module: row for row in self.rows(joined=None)}
        self.assertEqual(rows['shodan'].missing, [])
        self.assertTrue(rows['shodan'].reachable)

    def test_the_overview_shows_what_needs_attention(self):
        text = matterbot_admin.status_text(self.rows())
        self.assertIn('4 modules are loaded. 1 have a setting that still holds its placeholder, '
                      '2 cannot be used in any channel.', text)
        self.assertIn('| shodan | paid | to fill in: `APIURL.shodan.key` | `debug` (I am not in it) |', text)
        self.assertIn('| virustotal | paid | ready | none |', text)
        self.assertNotIn('| crtsh |', text)
        self.assertNotIn('| whois |', text)
        self.assertIn('Running without a key, which not every module needs: `whois`.', text)

    def test_named_modules_and_groups_are_shown_whatever_their_state(self):
        text = matterbot_admin.status_text(self.rows(), ['free', 'nosuch'])
        self.assertIn('| crtsh | free | ready | `soc` |', text)
        self.assertIn('| whois | free | no value: `APIURL.whois.key` | `any` |', text)
        self.assertNotIn('| shodan |', text)
        self.assertIn('Not loaded: `nosuch`.', text)
        # The header, the separator and one row for each of the four modules.
        self.assertEqual(matterbot_admin.status_text(self.rows(), ['all']).count('\n| '), 6)

    FAILED = {'needspkg': "ModuleNotFoundError: No module named 'pkg'"}

    def test_the_overview_shows_the_modules_that_could_not_be_imported(self):
        text = matterbot_admin.status_text(self.rows(), failed=self.FAILED)
        self.assertIn('4 modules are loaded, 1 could not be. 1 have a setting', text)
        self.assertIn("| needspkg | `ModuleNotFoundError: No module named 'pkg'` |", text)
        self.assertIn('| shodan | paid |', text)

    def test_a_broken_module_is_shown_when_named_or_with_all_and_not_otherwise(self):
        named = matterbot_admin.status_text(self.rows(), ['needspkg'], failed=self.FAILED)
        self.assertIn('| needspkg |', named)
        self.assertNotIn('Not loaded: `needspkg`', named)
        self.assertIn('| needspkg |', matterbot_admin.status_text(self.rows(), ['all'], failed=self.FAILED))
        other = matterbot_admin.status_text(self.rows(), ['crtsh'], failed=self.FAILED)
        self.assertNotIn('needspkg', other.split('**Module status**')[1].split('\n', 1)[1])

    def test_an_error_stays_in_its_cell(self):
        failed = {'evil': "Error: `x` | y\n| forged | row |"}
        text = matterbot_admin.status_text(self.rows(), failed=failed)
        row = [line for line in text.splitlines() if line.startswith('| evil |')]
        self.assertEqual(row, ["| evil | `Error: 'x' / y / forged / row /` |"])
        self.assertNotIn('| forged |', text)

    def test_without_failures_the_overview_is_as_before(self):
        self.assertEqual(matterbot_admin.status_text(self.rows(), failed={}),
                         matterbot_admin.status_text(self.rows()))

    def test_no_value_of_a_setting_is_ever_shown(self):
        settings = {'shodan': {'APIURL': {'shodan': {'key': 'sk-very-secret', 'other': '<your-other>'}}}}
        rows = matterbot_admin.module_status({'shodan': {'chans': ['any']}}, settings.get)
        text = matterbot_admin.status_text(rows, ['all'])
        self.assertNotIn('sk-very-secret', text)
        self.assertNotIn('<your-other>', text)
        self.assertIn('`APIURL.shodan.other`', text)


class CommandSettingsTests(unittest.TestCase):
    """matterbot_core.command_settings(): what a loaded module runs with."""

    def test_the_settings_of_a_loaded_module(self):
        tree = CommandTree({'keyed': {
            'defaults.py': "BINDS = ['@keyed']\nCHANS = ['any']\n",
            'command.py': SETTINGS + "settings.APIURL = {'keyed': {'key': '<your-api-key-here>'}}\n"
                          "def process(command, channel, username, params, files, conn):\n    return None\n",
        }})
        self.addCleanup(tree.close)
        commands, _ = matterbot_core.load_commands(str(tree.dir))
        settings = matterbot_core.command_settings(str(tree.dir), 'keyed')
        self.assertEqual(matterbot_admin.unset_settings(settings), (['APIURL.keyed.key'], []))
        rows = matterbot_admin.module_status(
            commands, lambda module: matterbot_core.command_settings(str(tree.dir), module))
        self.assertEqual([(row.module, row.placeholders) for row in rows], [('keyed', ['APIURL.keyed.key'])])

    def test_a_module_that_is_not_loaded_has_none(self):
        tree = CommandTree({})
        self.addCleanup(tree.close)
        tree.dir.mkdir(parents=True, exist_ok=True)
        self.assertIsNone(matterbot_core.command_settings(str(tree.dir), 'nosuch'))


class WiringTests(unittest.TestCase):
    """matterbot.py hands the work to matterbot_admin and keeps the checks."""

    source = MATTERBOT.read_text()

    def test_bind_and_unbind_go_through_rebind(self):
        self.assertIn('matterbot_admin.rebind(self.commands, channame, params, enable,', self.source)
        self.assertIn("paid=options.MCP.get('paid_modules')", self.source)

    def test_modules_that_could_not_be_imported_reach_the_status_and_keep_their_binds(self):
        start = self.source.index("commanddir = options.Modules['commanddir']")
        init = self.source[start:self.source.index('self._runner.commands = self.commands', start)]
        self.assertIn('matterbot_core.discover_commands(commanddir, self.commands, failed=self._load_failures)', init)
        self.assertIn('matterbot_core.resolve_commands(commanddir, self.commands, failed=self._load_failures)', init)
        # Taken between the two passes: the second one removes them from the registry.
        self.assertLess(init.index('self._unloaded_binds = '), init.index('matterbot_core.resolve_commands('))
        self.assertIn('cmdutils.bindmap_entries(self.commands, keep=self._unloaded_binds)', self.source)
        self.assertIn('matterbot_admin.status_text(rows, names, failed=self._load_failures)', self.source)

    def test_the_status_is_for_admins_in_a_direct_message(self):
        start = self.source.index('# The logic is in matterbot_admin.py')
        block = self.source[start:self.source.index('def _module_status')]
        self.assertLess(block.index('if not self.isadmin(userid)'), block.index('self._module_status(params[1:])'))
        self.assertLess(block.index("chaninfo['type'] != 'D'"), block.index('self._module_status(params[1:])'))


if __name__ == '__main__':
    unittest.main()
