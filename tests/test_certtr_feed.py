"""certtr reads USOM's security notifications from the JSON API that replaced its RSS feed."""

import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
URL = 'https://siberguvenlik.gov.tr/api/incident/index'
DETAIL = 'https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/'
# Two entries as the API served them on 2026-12-13, cut down to the fields the module reads.
ANSWER = {'totalCount': 8550, 'count': 20, 'page': 0, 'pageCount': 428, 'models': [
    {'id': 12889, 'title': 'TR-26-1744 (Bizim Hesap - Ön Muhasebe Programı Güvenlik Bildirimi)', 'slug': 'tr-26-1744',
     'desc': '<h3>Genel Bilgi</h3>', 'date': '2026-12-11 12:40:29.589737', 'language': 'tr'},
    {'id': 12888, 'title': 'TR-26-1743 (Apache HTTP Server Güvenlik Bildirimi)', 'slug': 'tr-26-1743',
     'desc': '<h3>Genel Bilgi</h3>', 'date': '2026-12-11 12:22:31.600869', 'language': 'tr'}]}


class Response:
    def __init__(self, body, status_code=200):
        self.body, self.status_code = body, status_code

    def json(self):
        if isinstance(self.body, Exception):
            raise self.body
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Case(unittest.TestCase):
    def run_module(self, body=ANSWER, status=200, **settings):
        asked, translated = [], []
        requests = types.ModuleType('requests')
        requests.get = lambda url, **kwargs: asked.append((url, kwargs)) or Response(body, status)
        argos = types.ModuleType('argostranslate')
        argos.package = types.SimpleNamespace(
            get_installed_packages=lambda: [types.SimpleNamespace(from_code='tr', to_code='en')])
        argos.translate = types.SimpleNamespace(translate=lambda text, a, b: translated.append(text) or f'EN({text})')
        feedutils_spec = importlib.util.spec_from_file_location('feedutils', ROOT / 'modules' / 'feedutils.py')
        feedutils = importlib.util.module_from_spec(feedutils_spec)
        feedutils_spec.loader.exec_module(feedutils)
        fakes = {'requests': requests, 'argostranslate': argos, 'feedutils': feedutils}
        saved = {name: sys.modules.get(name) for name in fakes}
        sys.modules.update(fakes)
        try:
            spec = importlib.util.spec_from_file_location('certtr_feed', ROOT / 'modules' / 'certtr' / 'feed.py')
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            values = dict(NAME='CERT TR', URL=URL, DETAILURL=DETAIL, CHANNELS=('news',), ENTRIES=10, TRANSLATION=False)
            values.update(settings)
            self.feedutils, self.asked, self.translated = feedutils, asked, translated
            return module.query(values)
        finally:
            for name, module in saved.items():
                if module is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = module


class CerttrTests(Case):
    def test_a_post_per_notification_linking_to_its_page(self):
        self.assertEqual(self.run_module(), [
            ['news', f'CERT TR: [TR-26-1744 (Bizim Hesap - Ön Muhasebe Programı Güvenlik Bildirimi)]({DETAIL}tr-26-1744)'],
            ['news', f'CERT TR: [TR-26-1743 (Apache HTTP Server Güvenlik Bildirimi)]({DETAIL}tr-26-1743)']])
        self.assertEqual(self.asked[0][0], URL)

    def test_the_title_is_translated_when_asked(self):
        posts = self.run_module(TRANSLATION=True, ENTRIES=1)
        self.assertEqual(posts, [['news', f'CERT TR: [EN(TR-26-1744 (Bizim Hesap - Ön Muhasebe Programı Güvenlik Bildirimi))]({DETAIL}tr-26-1744)']])
        self.assertEqual(len(self.translated), 1)

    def test_no_more_than_the_setting_says(self):
        self.assertEqual(len(self.run_module(ENTRIES=1)), 1)

    def test_an_error_status_is_a_failed_fetch(self):
        for status in (403, 404, 500):
            with self.assertRaisesRegex(Exception, f'HTTP {status}'):
                self.run_module(status=status)

    def test_an_answer_that_is_not_the_list_is_a_failed_fetch(self):
        for body in (ValueError('not JSON'), {'error': 'x'}, ['x'], {'models': 'x'}):
            with self.assertRaisesRegex(Exception, 'not the list of notifications'):
                self.run_module(body=body)

    def test_an_empty_list_is_a_quiet_feed(self):
        self.assertEqual(self.run_module(body={'models': []}), [])

    def test_an_entry_cannot_write_its_own_link(self):
        body = {'models': [
            {'title': 'Fine', 'slug': 'tr-26-1'},
            {'title': 'Bad slug', 'slug': 'x) [evil](https://evil.example/'},
            {'title': 'Up', 'slug': '../../admin'},
            {'title': '', 'slug': 'tr-26-2'},
            {'slug': 'tr-26-3'},
            'not an entry',
            {'title': 'A [bracket]\ntitle', 'slug': 'tr-26-4'}]}
        self.assertEqual(self.run_module(body=body), [
            ['news', f'CERT TR: [Fine]({DETAIL}tr-26-1)'],
            ['news', f'CERT TR: [A (bracket) title]({DETAIL}tr-26-4)']])

    def test_the_defaults_name_the_api(self):
        values = {}
        exec(compile((ROOT / 'modules' / 'certtr' / 'defaults.py').read_text(), 'defaults.py', 'exec'), values)
        self.assertEqual((values['URL'], values['DETAILURL']), (URL, DETAIL))


if __name__ == '__main__':
    unittest.main()
