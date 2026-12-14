"""A broken translation is not posted: the feed's own text is (feedutils.translated)."""

import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# What CERT-ES's titles became on 2026-12-14, shortened.
GARBAGE = 'mainstre' * 60 + 'Tajik' + 'mainstre' * 30 + 'stre@@'


def _feedutils():
    spec = importlib.util.spec_from_file_location('feedutils', ROOT / 'modules' / 'feedutils.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TranslatedTests(unittest.TestCase):
    def setUp(self):
        self.translated = _feedutils().translated

    def test_a_translation_is_used(self):
        self.assertEqual(self.translated('Múltiples vulnerabilidades en NetScaler Console de Citrix',
                                         'Multiple vulnerabilities in NetScaler Console by Citrix'),
                         'Multiple vulnerabilities in NetScaler Console by Citrix')
        # Shorter or a little longer is normal.
        self.assertEqual(self.translated('CVE-2026-151652', 'CVE-2026-151652'), 'CVE-2026-151652')
        self.assertEqual(self.translated('Avís', 'Notice of a security update'), 'Notice of a security update')

    def test_a_fragment_repeated_over_and_over_is_not(self):
        self.assertEqual(self.translated('CVE-2026-151652', GARBAGE), 'CVE-2026-151652')
        # Short enough to pass the length check: the repetition alone decides.
        self.assertEqual(self.translated('Aviso de seguridad para el producto X de la empresa Y',
                                         'Security notice notice notice notice notice for'),
                         'Aviso de seguridad para el producto X de la empresa Y')

    def test_unless_the_original_repeats_it_too(self):
        self.assertEqual(self.translated('Aviso ---------- importante', 'Notice ---------- important'),
                         'Notice ---------- important')

    def test_one_far_longer_than_its_original_is_not(self):
        self.assertEqual(self.translated('Aviso', 'A translation that says a great deal the short original never said, well past any length it could be.'),
                         'Aviso')

    def test_nothing_or_no_text_is_not(self):
        for nothing in ('', '   ', None, 42):
            self.assertEqual(self.translated('Aviso', nothing), 'Aviso')


class CertesTests(unittest.TestCase):
    """CERT-ES end to end, with the translation broken as it was."""

    def run_module(self, translate):
        feedutils = _feedutils()
        feedutils.parse = lambda url, **kwargs: types.SimpleNamespace(entries=[
            types.SimpleNamespace(title='CVE-2026-151652', link='https://www.incibe.es/en/incibe-cert/x'),
            types.SimpleNamespace(title='Múltiples vulnerabilidades en NetScaler', link='https://www.incibe.es/y')])
        argos = types.ModuleType('argostranslate')
        argos.package = types.SimpleNamespace(
            get_installed_packages=lambda: [types.SimpleNamespace(from_code='es', to_code='en')])
        argos.translate = types.SimpleNamespace(translate=lambda text, a, b: translate(text))
        fakes = {'argostranslate': argos, 'feedutils': feedutils}
        saved = {name: sys.modules.get(name) for name in fakes}
        sys.modules.update(fakes)
        try:
            spec = importlib.util.spec_from_file_location('certes_feed', ROOT / 'modules' / 'certes' / 'feed.py')
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module.query(dict(NAME='CERT ES', URLS=('https://www.incibe.es/feed/vulnerabilities',),
                                     CHANNELS=('news',), ENTRIES=10, TRANSLATION=True)).items
        finally:
            for name, module in saved.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module

    def test_a_broken_translation_posts_the_original_title(self):
        self.assertEqual(self.run_module(lambda text: GARBAGE), [
            ['news', 'CERT ES: [CVE-2026-151652](https://www.incibe.es/en/incibe-cert/x)'],
            ['news', 'CERT ES: [Múltiples vulnerabilidades en NetScaler](https://www.incibe.es/y)']])

    def test_a_working_one_posts_the_translation(self):
        posts = self.run_module(lambda text: {'Múltiples vulnerabilidades en NetScaler':
                                              'Multiple vulnerabilities in NetScaler'}.get(text, text))
        self.assertEqual(posts[1], ['news', 'CERT ES: [Multiple vulnerabilities in NetScaler](https://www.incibe.es/y)'])


class EveryTranslatingFeedTests(unittest.TestCase):
    def test_every_translation_goes_through_the_check(self):
        calls = {}
        for path in sorted((ROOT / 'modules').glob('*/feed.py')):
            source = path.read_text(encoding='utf-8')
            for line in source.splitlines():
                if 'translate.translate(' in line:
                    calls.setdefault(path.parent.name, []).append(line.strip())
        self.assertGreaterEqual(len(calls), 20)
        for module, lines in calls.items():
            for line in lines:
                self.assertRegex(line, r'feedutils\.translated\((str\()?title\)?, translate\.translate\(', module)


if __name__ == '__main__':
    unittest.main()
