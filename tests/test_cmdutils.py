"""Tests for the shared command-side indicator classifier (issue #284).

`commands/cmdutils.py` decides what kind of indicator a string is, and whether a
command should run for it. The dispatcher uses these to stop a shared bind like
@ioc fanning an IP out to domain-only and hash-only modules -- each of which
would otherwise answer with an error in the channel.

Stdlib-only, like the module under test, so it runs under the dependency-free
`python -m unittest` CI runner.
"""

import json
import sys
import datetime
import unittest
from pathlib import Path

# cmdutils lives in commands/, which is not on the path under the test runner.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "commands"))

import cmdutils


class ClassifyTests(unittest.TestCase):
    def _type(self, value):
        return cmdutils.classify(value)[1]

    def test_ipv4(self):
        self.assertEqual('ip', self._type('8.8.8.8'))

    def test_ipv6(self):
        self.assertEqual('ipv6', self._type('2001:4860:4860::8888'))

    def test_domain(self):
        self.assertEqual('domain', self._type('evil.example.com'))

    def test_url(self):
        self.assertEqual('url', self._type('https://evil.example.com/a?b=c'))

    def test_md5_sha1_sha256(self):
        self.assertEqual('md5', self._type('d41d8cd98f00b204e9800998ecf8427e'))
        self.assertEqual('sha1', self._type('a' * 40))
        self.assertEqual('sha256', self._type('a' * 64))

    def test_cidr_ranges(self):
        self.assertEqual('cidr', self._type('10.0.0.0/8'))
        self.assertEqual('cidr', self._type('2001:db8::/32'))
        # A prefix written with host bits set is still a range, not an address.
        self.assertEqual('cidr', self._type('8.8.8.8/24'))

    def test_bare_address_is_not_a_cidr(self):
        # The distinction the separate type exists for: a single address must
        # stay ip/ipv6 so it does not route to netblock-only lookups.
        self.assertEqual('ip', self._type('8.8.8.8'))
        self.assertEqual('ipv6', self._type('2001:db8::1'))

    def test_number_and_partial_ip_are_not_cidr(self):
        # ip_network is lenient; make sure it does not swallow non-ranges.
        self.assertIsNone(self._type('32'))
        self.assertIsNone(self._type('1.2.3'))
        self.assertIsNone(self._type('evil.com/24'))

    def test_non_indicator_is_none(self):
        self.assertIsNone(self._type('notanindicator'))
        self.assertIsNone(self._type('some free text query'))

    def test_empty_and_none_are_none(self):
        self.assertIsNone(self._type(''))
        self.assertIsNone(self._type('   '))
        self.assertIsNone(cmdutils.classify(None)[1])

    def test_hash_wins_over_domain_shaped_confusion(self):
        # A 64-char hex string is a SHA256, never a (bizarre) hostname.
        self.assertEqual('sha256', self._type('deadbeef' * 8))

    def test_normalises_case_and_whitespace(self):
        value, itype = cmdutils.classify('  D41D8CD98F00B204E9800998ECF8427E  ')
        self.assertEqual('md5', itype)
        self.assertEqual('d41d8cd98f00b204e9800998ecf8427e', value)

    def test_refangs_defanged_indicators(self):
        # Threat-intel indicators are shared defanged; a pasted one is the
        # indicator, not a typo.
        self.assertEqual(('8.8.8.8', 'ip'), cmdutils.classify('8[.]8[.]8[.]8'))
        self.assertEqual('url', cmdutils.classify('hxxp://bad[.]com/x')[1])
        self.assertEqual('domain', cmdutils.classify('bad[.]com')[1])

    def test_an_ipv6_zone_is_not_an_address(self):
        # ipaddress.ip_address() and ip_network() take any text after the %, backticks and mentions included,
        # and modules echo the value they get in a code span: `@ioc fe80::1%`@all`` posted @all outside it.
        for value in ('fe80::1%eth0', 'fe80::1%`@all`', 'fe80::1%<@channel>', 'fe80::1%25', 'fe80::1%1/128'):
            with self.subTest(value=value):
                self.assertEqual((value, None), cmdutils.classify(value))

    def test_addresses_without_a_zone_are_still_addresses(self):
        self.assertEqual(('fe80::1', 'ipv6'), cmdutils.classify('fe80::1'))
        self.assertEqual(('2001:db8::/32', 'cidr'), cmdutils.classify('2001:db8::/32'))
        self.assertEqual('url', self._type('https://example.com/a%20b'))

    def test_cve_identifiers(self):
        self.assertEqual(('CVE-2021-44228', 'cve'), cmdutils.classify('CVE-2021-44228'))
        self.assertEqual(('CVE-2021-44228', 'cve'), cmdutils.classify(' cve-2021-44228 '))
        self.assertEqual('cve', self._type('CVE-2024-1234567'))

    def test_things_that_only_look_like_a_cve_are_not(self):
        for value in ('CVE-2021', 'CVE-2021-123', 'CVE-21-44228', '2021-44228', 'CVE-2021-44228x',
                      'XCVE-2021-44228', 'CVE-2021-123456789', 'CVE 2021 44228'):
            with self.subTest(value=value):
                self.assertIsNone(self._type(value))

    def test_as_numbers(self):
        self.assertEqual(('AS15169', 'asn'), cmdutils.classify('AS15169'))
        self.assertEqual(('AS15169', 'asn'), cmdutils.classify('as15169'))
        self.assertEqual(('AS15169', 'asn'), cmdutils.classify('AS015169'))
        self.assertEqual('asn', self._type('AS4294967295'))

    def test_a_bare_number_is_not_an_as_number(self):
        # A port, a count, an id: far more often than an AS number. The AI
        # analyst may look up whatever classifies, so the prefix is required.
        for value in ('15169', 'AS', 'AS-15169', 'AS 15169', 'ASN15169', 'AS15169x', 'AS4294967296',
                      'AS12345678901', 'as.15169'):
            with self.subTest(value=value):
                self.assertIsNone(self._type(value))

    def test_attack_techniques(self):
        self.assertEqual(('T1059', 'technique'), cmdutils.classify('T1059'))
        self.assertEqual(('T1059.001', 'technique'), cmdutils.classify('t1059.001'))
        self.assertEqual(('T1059.001', 'technique'), cmdutils.classify(' T1059.001 '))

    def test_things_that_only_look_like_a_technique_are_not(self):
        for value in ('T105', 'T10590', 'T1059.01', 'T1059.0012', 'T1059.', 'TA0001', 'T-1059',
                      'T1059 001', '1059', 'XT1059'):
            with self.subTest(value=value):
                self.assertIsNone(self._type(value))

    def test_the_new_types_do_not_take_anything_from_the_old_ones(self):
        self.assertEqual('domain', self._type('as15169.net'))
        self.assertEqual('domain', self._type('cve-2021-44228.example.com'))
        self.assertEqual('domain', self._type('t1059.example.com'))
        self.assertEqual('md5', self._type('a5' * 16))

    def test_every_returned_type_is_in_the_vocabulary(self):
        for value in ['8.8.8.8', '::1', 'a.io', 'http://a.io', 'a' * 32, 'a' * 40, 'a' * 64,
                      'CVE-2021-44228', 'AS15169', 'T1059.001']:
            self.assertIn(cmdutils.classify(value)[1], cmdutils.TYPES)


class CountryFieldTests(unittest.TestCase):
    """A country gets its flag only where the code and the name cannot leave their place."""

    def test_a_code_and_a_plain_name_get_the_flag(self):
        self.assertEqual(cmdutils.country_field('US', 'United States', group='Location'), {
            'name': 'Country', 'value': ':flag-us: `United States`', 'stixtype': 'x-mb:markdown', 'group': 'Location'})
        self.assertEqual(cmdutils.country_field('ci', "Côte d'Ivoire")['value'], ":flag-ci: `Côte d'Ivoire`")

    def test_without_a_name_the_code_is_shown(self):
        self.assertEqual(cmdutils.country_field('NL', name='Geo'),
                         {'name': 'Geo', 'value': ':flag-nl: `NL`', 'stixtype': 'x-mb:markdown'})

    def test_anything_else_is_data_without_a_flag(self):
        cases = (('US\n', 'United States'), ('USA', 'United States'), ('U1', 'X'), (None, 'X'),
                 ('US', 'United States\n'), ('US', 'A`@all`'), ('US', 'A|B'), ('US', '[x](https://evil.example)'),
                 ('US', ''), ('US: @all :x', None))
        for code, country in cases:
            with self.subTest(code=code, country=country):
                field = cmdutils.country_field(code, country)
                self.assertNotIn('stixtype', field)
                self.assertEqual(field['value'], str(code if country is None else country))


class AcceptsTests(unittest.TestCase):
    def test_no_declaration_accepts_anything(self):
        # Backwards compatibility: an un-annotated command runs as before.
        self.assertTrue(cmdutils.accepts({}, 'ip'))
        self.assertTrue(cmdutils.accepts({'accepts': None}, 'domain'))
        self.assertTrue(cmdutils.accepts({}, None))

    def test_declared_type_matches(self):
        self.assertTrue(cmdutils.accepts({'accepts': ['ip', 'ipv6']}, 'ip'))

    def test_declared_type_excludes_others(self):
        self.assertFalse(cmdutils.accepts({'accepts': ['domain']}, 'ip'))

    def test_declared_command_skips_unclassifiable_input(self):
        # None must not match a type-aware command -- that is what keeps junk
        # input from reaching a module that declared what it accepts.
        self.assertFalse(cmdutils.accepts({'accepts': ['ip']}, None))


class NormaliseAcceptsTests(unittest.TestCase):
    def test_valid_list_passes_through_known_types(self):
        self.assertEqual(['ip', 'domain'], cmdutils.normalise_accepts(['ip', 'domain']))

    def test_unknown_types_are_dropped(self):
        # A typo like 'ipv4' must not create a rule that can never match.
        self.assertEqual(['ip'], cmdutils.normalise_accepts(['ip', 'ipv4', 'bogus']))

    def test_all_unknown_becomes_none_not_empty(self):
        # An all-garbage ACCEPTS becomes accept-anything, not accept-nothing;
        # accept-nothing would make the module silently dead.
        self.assertIsNone(cmdutils.normalise_accepts(['ipv4', 'bogus']))

    def test_non_list_becomes_none(self):
        self.assertIsNone(cmdutils.normalise_accepts('ip'))
        self.assertIsNone(cmdutils.normalise_accepts(None))
        self.assertIsNone(cmdutils.normalise_accepts([]))


class RoutingBehaviourTests(unittest.TestCase):
    """Exercise the dispatch decision the way matterbot.py does, on the real
    ACCEPTS declared by the starter-set modules -- classify the arg, then keep
    only the modules that accept it."""

    # Mirrors the three modules annotated in this change.
    COMMANDS = {
        'crtsh':    {'accepts': ['domain']},
        'malshare': {'accepts': ['md5', 'sha1', 'sha256']},
        'ipinfo':   {'accepts': ['ip', 'ipv6']},
        'legacy':   {},  # un-annotated: must still run for everything
    }

    def _route(self, arg):
        _, itype = cmdutils.classify(arg)
        return sorted(m for m, entry in self.COMMANDS.items()
                      if cmdutils.accepts(entry, itype))

    def test_ip_routes_to_ip_module_and_legacy_only(self):
        self.assertEqual(['ipinfo', 'legacy'], self._route('8.8.8.8'))

    def test_domain_routes_to_domain_module_and_legacy_only(self):
        self.assertEqual(['crtsh', 'legacy'], self._route('evil.example.com'))

    def test_hash_routes_to_hash_module_and_legacy_only(self):
        self.assertEqual(['legacy', 'malshare'], self._route('a' * 64))

    def test_junk_routes_to_legacy_only(self):
        # notanindicator classifies to None: type-aware modules all drop out,
        # only the un-annotated one remains. Once the whole @ioc set is
        # annotated, this becomes empty -> the dispatcher's no-match reply.
        self.assertEqual(['legacy'], self._route('notanindicator'))

    def test_ip_module_is_not_called_for_a_domain(self):
        self.assertNotIn('ipinfo', self._route('evil.example.com'))

    def test_domain_module_is_not_called_for_an_ip(self):
        self.assertNotIn('crtsh', self._route('8.8.8.8'))


class WindowTests(unittest.TestCase):
    """The window after an indicator: days, weeks or a start date in the past (#541)."""

    def test_days_weeks_and_a_start_date(self):
        today = datetime.date(2026, 12, 22)
        for text, days in (('90d', 90), ('12W', 84), (' 7d ', 7), ('2026-10-01', 82)):
            with self.subTest(text=text):
                self.assertEqual(cmdutils.window_days(text, today), days)

    def test_anything_else_names_no_window(self):
        today = datetime.date(2026, 12, 22)
        for text in ('0d', '2026-12-22', '2027-01-01', '90', '90 days', 'd', '12345d', '-5d', '', None, 90, ['90d']):
            with self.subTest(text=text):
                self.assertIsNone(cmdutils.window_days(text, today))

    def test_the_declaration_reaches_the_registry(self):
        @cmdutils.takes_window
        def process(command, channel, username, params, files, conn):
            return None
        self.assertTrue(cmdutils.declared(process)['window'])
        self.assertFalse(cmdutils.declared(lambda *a: None)['window'])


class HandlesDecoratorTests(unittest.TestCase):
    """The decorator is the source of truth for a command's accepted types; the
    loader reads the attribute it attaches and feeds it through normalise_accepts."""

    def test_attaches_declared_types(self):
        @cmdutils.handles(cmdutils.IP, cmdutils.DOMAIN)
        def process():
            pass
        self.assertEqual((cmdutils.IP, cmdutils.DOMAIN), process.accepts)

    def test_loader_path_normalises_to_known_types(self):
        @cmdutils.handles(cmdutils.MD5, cmdutils.SHA1)
        def process():
            pass
        self.assertEqual(['md5', 'sha1'], cmdutils.normalise_accepts(process.accepts))

    def test_undecorated_process_accepts_anything(self):
        # No decorator -> no attribute -> normalise_accepts(None) -> accept-anything.
        def process():
            pass
        self.assertIsNone(cmdutils.normalise_accepts(getattr(process, 'accepts', None)))
        self.assertTrue(cmdutils.accepts({'accepts': None}, 'ip'))


class ShippedAcceptsTests(unittest.TestCase):
    """Assert routing invariants against the types actually declared by the
    @cmdutils.handles(...) decorator on each real module's process(), so a bad
    edit to a real module is caught -- not a copy of the values kept in this
    test. Read via AST (not import) to stay dependency-free: command.py pulls in
    requests and friends the stdlib test runner does not have.
    """

    COMMANDS_DIR = Path(__file__).resolve().parent.parent / "commands"

    @staticmethod
    def _resolve(arg):
        # Decorator args are the cmdutils.<NAME> constants (e.g. cmdutils.IP);
        # resolve to their canonical string value. Bare names and plain string
        # literals are handled too, so the test does not care which form is used.
        import ast
        if isinstance(arg, ast.Attribute):
            return getattr(cmdutils, arg.attr)
        if isinstance(arg, ast.Name):
            return getattr(cmdutils, arg.id)
        if isinstance(arg, ast.Constant):
            return arg.value
        raise AssertionError(f"unexpected @handles argument: {ast.dump(arg)}")

    def _accepts(self, module):
        import ast
        src = (self.COMMANDS_DIR / module / "command.py").read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(src)):
            if not (isinstance(node, ast.FunctionDef) and node.name == "process"):
                continue
            for dec in node.decorator_list:
                func = dec.func if isinstance(dec, ast.Call) else None
                name = getattr(func, "attr", getattr(func, "id", None))
                if name == "handles":
                    return [self._resolve(a) for a in dec.args]
        return None

    def _routes_to(self, module, value):
        entry = {'accepts': cmdutils.normalise_accepts(self._accepts(module))}
        _, itype = cmdutils.classify(value)
        return cmdutils.accepts(entry, itype)

    def test_every_declared_accepts_is_valid(self):
        # A typo would be normalised away; declared and normalised must agree, or
        # the module would silently accept more (or fewer) types than intended.
        for module in ['bssc', 'honeydb', 'ipwhois', 'malwarebazaar', 'ripewhois',
                       'sslmate', 'threatbook', 'threatfox', 'threatrip', 'urlhaus',
                       'wayback', 'crtsh', 'malshare', 'ipinfo',
                       'abuseipdb', 'circlpdns']:
            declared = self._accepts(module)
            self.assertIsNotNone(declared, f"{module} lost its @cmdutils.handles(...)")
            self.assertEqual(declared, cmdutils.normalise_accepts(declared),
                             f"{module} @handles has an unknown/typo'd type")

    def test_hash_only_modules_reject_ip_and_domain(self):
        for module in ['malwarebazaar', 'malshare']:
            self.assertFalse(self._routes_to(module, '8.8.8.8'))
            self.assertFalse(self._routes_to(module, 'evil.com'))
            self.assertTrue(self._routes_to(module, 'a' * 64))

    def test_ipv4_only_modules_are_not_called_for_ipv6(self):
        # ipwhois/ripewhois/threatfox validate with a v4 regex; a v6 indicator
        # must not route to them (they would reject it).
        for module in ['ipwhois', 'ripewhois', 'threatfox']:
            self.assertTrue(self._routes_to(module, '8.8.8.8'))
            self.assertFalse(self._routes_to(module, '2001:db8::1'))

    def test_honeydb_handles_ipv6(self):
        # honeydb validates with ipaddress, so it does take v6 -- and must route.
        self.assertTrue(self._routes_to('honeydb', '2001:db8::1'))

    def test_wayback_is_url_only(self):
        self.assertTrue(self._routes_to('wayback', 'http://evil.com/x'))
        self.assertFalse(self._routes_to('wayback', 'evil.com'))
        self.assertFalse(self._routes_to('wayback', '8.8.8.8'))

    def test_netblock_modules_take_cidr_and_single_addresses(self):
        for module in ['abuseipdb', 'circlpdns']:
            self.assertTrue(self._routes_to(module, '10.0.0.0/8'))
            self.assertTrue(self._routes_to(module, '8.8.8.8'))
            self.assertTrue(self._routes_to(module, '2001:db8::/32'))

    def test_single_address_modules_do_not_take_cidr(self):
        # honeydb/ipinfo look up one address; a range must not route to them.
        for module in ['honeydb', 'ipinfo']:
            self.assertTrue(self._routes_to(module, '8.8.8.8'))
            self.assertFalse(self._routes_to(module, '10.0.0.0/8'))

    def test_circlpdns_takes_domains_abuseipdb_does_not(self):
        self.assertTrue(self._routes_to('circlpdns', 'evil.com'))
        self.assertFalse(self._routes_to('abuseipdb', 'evil.com'))


if __name__ == "__main__":
    unittest.main()


class BindmapTests(unittest.TestCase):
    """Saving the bindmap must not depend on every saved entry having been loaded."""

    @staticmethod
    def _process(*args):
        return None

    def _registry(self):
        return {
            'crtsh': {'binds': ['@crtsh', '@ioc'], 'chans': ['soc'], 'accepts': ['domain'],
                      'aitool': True, 'help': {'DEFAULT': {'desc': 'x'}}, 'process': self._process},
            # Saved by an earlier start; its command.py is gone, so it was never loaded.
            'oldmodule': {'binds': ['@old', '@ioc'], 'chans': ['soc']},
        }

    def test_an_entry_never_loaded_is_dropped(self):
        commands = self._registry()
        self.assertEqual(cmdutils.drop_unloaded(commands), ['oldmodule'])
        self.assertEqual(list(commands), ['crtsh'])

    def test_bindmap_entries_survive_an_entry_without_help_or_process(self):
        # The shipped bug: `del entry['help']` raised KeyError for such an entry,
        # so the bindmap was never saved again.
        saved = cmdutils.bindmap_entries(self._registry())
        self.assertEqual(saved['oldmodule'], {'binds': ['@old', '@ioc'], 'chans': ['soc']})
        self.assertEqual(saved['crtsh'], {'binds': ['@crtsh', '@ioc'], 'chans': ['soc'],
                                          'accepts': ['domain'], 'aitool': True})
        json.dumps(saved)

    def test_a_kept_entry_is_saved_until_its_module_loads_again(self):
        # A module that could not be imported on this start keeps its binds (#431).
        commands = self._registry()
        del commands['oldmodule']
        keep = {'broken': {'binds': ['@mine'], 'chans': ['soc'], 'process': self._process},
                'crtsh': {'binds': ['@stale'], 'chans': []}}
        saved = cmdutils.bindmap_entries(commands, keep=keep)
        self.assertEqual(saved['broken'], {'binds': ['@mine'], 'chans': ['soc']})
        self.assertEqual(saved['crtsh']['binds'], ['@crtsh', '@ioc'])     # the loaded module wins
        saved['broken']['binds'].append('@x')
        self.assertEqual(keep['broken']['binds'], ['@mine'])

    def test_the_saved_copy_does_not_share_lists_with_the_registry(self):
        commands = self._registry()
        saved = cmdutils.bindmap_entries(commands)
        saved['crtsh']['binds'].append('@x')
        self.assertEqual(commands['crtsh']['binds'], ['@crtsh', '@ioc'])
