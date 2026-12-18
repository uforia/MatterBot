"""argostrans keeps the translation inside the code span it posts it in (#430).

The `argostranslate` package is not run: stand-ins list one language pair and return the translation.
"""

import importlib
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402

INDEX = [{'from_code': 'es', 'from_name': 'Spanish', 'to_code': 'en', 'to_name': 'English'}]


def _run(params, translation):
    """process() with the model translating anything to `translation`. Returns its text."""
    pair = types.SimpleNamespace(from_code='es', to_code='en', download=lambda: '/nonexistent/es_en.argosmodel')
    package = types.ModuleType('argostranslate.package')
    package.get_installed_packages = lambda: [pair]
    package.update_package_index = lambda: None
    package.get_available_packages = lambda: [pair]
    package.install_from_path = lambda path: None
    translate = types.ModuleType('argostranslate.translate')
    translate.translate = lambda content, source, destination: translation
    library = types.ModuleType('argostranslate')
    library.package, library.translate = package, translate
    stand_ins = {'argostranslate': library, 'argostranslate.package': package, 'argostranslate.translate': translate}
    with harness._isolated(REPO_ROOT) as wire, mock.patch.dict(sys.modules, stand_ins):
        wire.payload = INDEX
        command = importlib.import_module('commands.argostrans.command')
        result = command.process('@argos', 'soc', 'alice', list(params), [], None)
        return '\n'.join(message.get('text', '') for message in result['messages'])


class TranslationTests(unittest.TestCase):
    def test_the_translation_stays_in_its_code_span(self):
        text = _run(['es', 'hola'], 'x`@all [p](https://evil.example/p)\ny')
        self.assertEqual(text, '**Argos Translation Results**:\n`x@all [p](https://evil.example/p) y`')
        self.assertEqual(harness._escapes(text)[0], [])

    def test_an_ordinary_translation_reads_as_before(self):
        self.assertEqual(_run(['es', 'hola', 'amigo'], 'hello friend'),
                         '**Argos Translation Results**:\n`hello friend`')


if __name__ == '__main__':
    unittest.main()
