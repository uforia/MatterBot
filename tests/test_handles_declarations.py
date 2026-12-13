"""A module's `@cmdutils.handles(...)` says what the module really looks up.

Chat dispatch classifies the first word and calls only the modules that declare
its type (#284). So a type that is missing from the declaration is a lookup the
module can do and no longer gets, and a type that is declared but not acted on
is a call that only produces noise in the channel.
"""

import importlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

ONION = 'duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion'
# One value per indicator type; onionlookup only acts on an .onion name.
SAMPLES = {None: dict(harness.SAMPLES),
           'onionlookup': dict(harness.SAMPLES, domain=ONION, url='http://' + ONION)}

# The modules bound to @ioc that this change gave a declaration.
DECLARED_HERE = {
    'maltiverse': {'ip', 'ipv6', 'domain', 'url', 'sha256'},
    'metadefender': {'ip', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256'},
    'onionlookup': {'domain', 'url'},
    'urlscan': {'ip', 'ipv6', 'domain', 'url', 'sha256'},
    'virustotal': {'ip', 'domain', 'url', 'md5', 'sha1', 'sha256'},
    'yaraify': {'md5', 'sha1', 'sha256'},
}


def looked_up(module):
    """(declared types, types the module sends a request for), or None if it cannot be imported here."""
    with harness._isolated(REPO_ROOT) as wire:
        cmdutils = importlib.import_module('commands.cmdutils')
        try:
            command = importlib.import_module(f'commands.{module}.command')
        except Exception:
            return None
        harness._set_keys(command.settings)
        bind = (getattr(command.settings, 'BINDS', None) or ['@probe'])[0]
        requested = set()
        for itype, sample in SAMPLES.get(module, SAMPLES[None]).items():
            assert cmdutils.classify(sample)[1] == itype, sample
            _, calls, _ = harness._call(command.process, bind, wire, sample, payload={})
            if calls:
                requested.add(itype)
        return set(cmdutils.declared(command.process)['accepts'] or ()), requested


class DeclarationTests(unittest.TestCase):
    def test_the_six_modules_declare_exactly_what_they_look_up(self):
        for module, expected in DECLARED_HERE.items():
            with self.subTest(module=module):
                declared, requested = looked_up(module)
                self.assertEqual(declared, expected)
                self.assertEqual(requested, expected)

    def test_a_type_outside_the_declaration_is_not_dispatched_to_the_module(self):
        cmdutils = importlib.import_module('commands.cmdutils')
        for module, expected in DECLARED_HERE.items():
            entry = {'accepts': sorted(expected)}
            for itype, sample in harness.SAMPLES.items():
                with self.subTest(module=module, type=itype):
                    self.assertEqual(cmdutils.accepts(entry, cmdutils.classify(sample)[1]), itype in expected)
            with self.subTest(module=module, type='free text'):
                self.assertFalse(cmdutils.accepts(entry, cmdutils.classify(harness.FREE_TEXT)[1]))


if __name__ == '__main__':
    unittest.main()
