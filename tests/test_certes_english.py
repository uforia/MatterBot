"""CERT-ES posts an entry's English page where INCIBE has one (modules/certes/feed.py)."""

import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ADVISORY = 'https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-clibo-manager-de-quantico-web'
ADVISORY_EN = 'https://www.incibe.es/en/incibe-cert/notices/aviso/multiple-vulnerabilities-quantico-webs-clibo-manager'
VENDOR = 'https://www.incibe.es/incibe-cert/alerta-temprana/avisos/multiples-vulnerabilidades-en-netscaler-console-de-citrix'
CVE = 'https://www.incibe.es/incibe-cert/alerta-temprana/vulnerabilidades/cve-2026-6288'
CVE_EN = 'https://www.incibe.es/en/incibe-cert/early-warning/vulnerabilities/cve-2026-6288'


def page(title, es=None, en=None):
    """The parts of an INCIBE page that are read, as the site writes them."""
    links = ''.join(f'<link rel="alternate" hreflang="{lang}" href="{href}" />\n'
                    for lang, href in (('es', es), ('en', en)) if href)
    return f'<html lang="en"><head>\n<title>{title} | INCIBE-CERT | INCIBE</title>\n{links}</head></html>'


TRANSLATED = page('Multiple vulnerabilities in Quantico Web&#039;s Clibo Manager', es=ADVISORY, en=ADVISORY_EN)
SPANISH_ONLY = page('Múltiples vulnerabilidades en NetScaler Console de Citrix', es=VENDOR)
NOT_FOUND = page('Página no encontrada', es='https://www.incibe.es/404', en='https://www.incibe.es/en/page-not-found')


def entry(nid, title, link):
    return types.SimpleNamespace(id=f'{nid} at https://www.incibe.es', title=title, link=link)


FEED = [entry(718994, 'CVE-2026-6288', CVE),
        entry(718683, 'Múltiples vulnerabilidades en Clibo Manager de Quantico Web', ADVISORY),
        entry(717890, 'Múltiples vulnerabilidades en NetScaler Console de Citrix', VENDOR)]


def load():
    spec = importlib.util.spec_from_file_location('feedutils', ROOT / 'modules' / 'feedutils.py')
    feedutils = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(feedutils)
    argos = types.ModuleType('argostranslate')
    argos.package = types.SimpleNamespace(
        get_installed_packages=lambda: [types.SimpleNamespace(from_code='es', to_code='en')])
    argos.translate = types.SimpleNamespace(translate=lambda text, a, b: 'MT ' + text)
    fakes = {'argostranslate': argos, 'feedutils': feedutils}
    saved = {name: sys.modules.get(name) for name in fakes}
    sys.modules.update(fakes)
    try:
        spec = importlib.util.spec_from_file_location('certes_feed', ROOT / 'modules' / 'certes' / 'feed.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        for name, old in saved.items():
            if old is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = old
    return module


class Site:
    """/en/node/<id> as the site answers it; counts what was asked."""

    def __init__(self, pages):
        self.pages, self.asked = pages, []

    def __call__(self, url):
        self.asked.append(url)
        answer = self.pages[url.rsplit('/', 1)[1]]
        if isinstance(answer, Exception):
            raise answer
        return answer() if callable(answer) else answer


class PageTests(unittest.TestCase):
    def setUp(self):
        self.module = load()

    def test_an_english_page_gives_its_title_and_address(self):
        self.assertEqual(self.module.english_of(TRANSLATED, ADVISORY),
                         ("Multiple vulnerabilities in Quantico Web's Clibo Manager", ADVISORY_EN))

    def test_a_page_without_an_english_version_gives_nothing(self):
        self.assertIsNone(self.module.english_of(SPANISH_ONLY, VENDOR))

    def test_the_page_not_found_page_is_not_an_english_version(self):
        self.assertIsNone(self.module.english_of(NOT_FOUND, ADVISORY))

    def test_nor_is_the_english_version_of_another_entry(self):
        self.assertIsNone(self.module.english_of(TRANSLATED, VENDOR))

    def test_nor_one_off_the_site(self):
        self.assertIsNone(self.module.english_of(page('X', es=ADVISORY, en='https://example.com/en/x'), ADVISORY))

    def test_a_vulnerability_is_its_spanish_address_translated(self):
        self.assertEqual(self.module.english_cve(CVE), CVE_EN)
        self.assertIsNone(self.module.english_cve(ADVISORY))
        self.assertIsNone(self.module.english_cve(CVE + '/../../x'))

    def test_the_node_is_read_from_the_guid(self):
        self.assertEqual(self.module.node(FEED[1]), '718683')
        for guid in (None, '', '718683', '718683 at https://example.com', 'x at https://www.incibe.es'):
            self.assertIsNone(self.module.node(types.SimpleNamespace(id=guid)))
        self.assertIsNone(self.module.node(types.SimpleNamespace()))


AS_BEFORE = [['news', f'CERT ES: [MT CVE-2026-6288]({CVE})'],
             ['news', f'CERT ES: [MT Múltiples vulnerabilidades en Clibo Manager de Quantico Web]({ADVISORY})'],
             ['news', f'CERT ES: [MT Múltiples vulnerabilidades en NetScaler Console de Citrix]({VENDOR})']]
IN_ENGLISH = [['news', f'CERT ES: [CVE-2026-6288]({CVE_EN})'],
              ['news', f"CERT ES: [Multiple vulnerabilities in Quantico Web's Clibo Manager]({ADVISORY_EN})"],
              ['news', f'CERT ES: [MT Múltiples vulnerabilidades en NetScaler Console de Citrix]({VENDOR})']]


class QueryTests(unittest.TestCase):
    def setUp(self):
        self.module = load()
        self.feed, self.asked_for = list(FEED), []
        def parse(url, **kwargs):
            self.asked_for.append(kwargs)
            return types.SimpleNamespace(entries=list(self.feed))
        self.module.feedutils.parse = parse
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, 'certes.english.json')

    def after_the_first_run(self, known=None):
        with open(self.path, 'w', encoding='utf-8') as f:
            json.dump(known or {}, f)

    def known(self):
        with open(self.path, encoding='utf-8') as f:
            return json.load(f)

    def run_module(self, site, english=True):
        self.module.fetch_page = site
        return self.module.query(dict(NAME='CERT ES', URLS=('https://www.incibe.es/feed/x',), CHANNELS=('news',),
                                      ENTRIES=10, TRANSLATION=True, ENGLISH=english, ENGLISH_PAGES=self.path))

    def test_a_new_entry_with_an_english_page_is_posted_in_english(self):
        self.after_the_first_run()
        site = Site({'718683': TRANSLATED, '717890': SPANISH_ONLY})
        result = self.run_module(site)
        self.assertEqual(result.items, IN_ENGLISH)
        self.assertEqual(result.errors, [])
        # A vulnerability needs no lookup.
        self.assertEqual(sorted(site.asked), ['https://www.incibe.es/en/node/717890', 'https://www.incibe.es/en/node/718683'])

    def test_off_it_is_posted_as_before(self):
        site = Site({})
        self.assertEqual(self.run_module(site, english=False).items, AS_BEFORE)
        self.assertEqual(site.asked, [])
        self.assertFalse(os.path.exists(self.path))

    def test_the_first_run_takes_what_is_in_the_feeds_as_posted_and_looks_nothing_up(self):
        site = Site({})
        result = self.run_module(site)
        self.assertEqual(result.items, AS_BEFORE)
        self.assertEqual(result.errors, [])
        self.assertEqual(site.asked, [])
        # Read in full, not "only if changed": no node is missed.
        self.assertEqual(self.asked_for, [{'agent': self.module.AGENT, 'etag': None, 'modified': None}])
        self.assertEqual(sorted(self.known()), ['717890', '718683', '718994'])
        # Nor are they posted in English later; a node that is new is.
        self.feed.append(entry(718847, 'Desarticulada una red', 'https://www.incibe.es/incibe-cert/publicaciones/bitacora-de-seguridad/x'))
        later = self.run_module(Site({'718847': page('Network dismantled', es=self.feed[-1].link,
                                                     en='https://www.incibe.es/en/incibe-cert/publications/x')}))
        self.assertEqual(later.items, AS_BEFORE + [['news', 'CERT ES: [Network dismantled](https://www.incibe.es/en/incibe-cert/publications/x)']])
        self.assertEqual(self.asked_for[-1], {'agent': self.module.AGENT})

    def test_an_unreadable_file_is_a_first_run(self):
        with open(self.path, 'w', encoding='utf-8') as f:
            f.write('{not json')
        site = Site({})
        self.assertEqual(self.run_module(site).items, AS_BEFORE)
        self.assertEqual(site.asked, [])
        self.assertEqual(sorted(self.known()), ['717890', '718683', '718994'])

    def test_a_node_is_looked_up_once(self):
        self.after_the_first_run()
        self.run_module(Site({'718683': TRANSLATED, '717890': SPANISH_ONLY}))
        site = Site({})
        self.assertEqual(self.run_module(site).items, IN_ENGLISH)
        self.assertEqual(site.asked, [])

    def test_a_revised_entry_is_looked_at_again(self):
        self.after_the_first_run()
        self.run_module(Site({'718683': TRANSLATED, '717890': SPANISH_ONLY}))
        self.feed[2] = entry(717890, '[Actualización 15/12/2026] Múltiples vulnerabilidades en NetScaler Console de Citrix', VENDOR)
        site = Site({'717890': SPANISH_ONLY})
        result = self.run_module(site)
        self.assertEqual(site.asked, ['https://www.incibe.es/en/node/717890'])
        self.assertEqual(result.items[2][1],
                         f'CERT ES: [MT \\[Actualización 15/12/2026\\] Múltiples vulnerabilidades en NetScaler Console de Citrix]({VENDOR})')

    def test_a_page_that_cannot_be_read_is_posted_as_before_and_stays_so(self):
        self.after_the_first_run()
        result = self.run_module(Site({'718683': OSError('HTTP Error 403: Forbidden'), '717890': SPANISH_ONLY}))
        # The vulnerability needs no page; the advisory whose page failed goes out as before.
        self.assertEqual(result.items, [IN_ENGLISH[0], AS_BEFORE[1], AS_BEFORE[2]])
        self.assertEqual(result.errors, [('English pages', '1 of 2 not read, posted as before: OSError: HTTP Error 403: Forbidden')])
        # Its English page now there, it is not posted again in English.
        later = self.run_module(Site({'718683': TRANSLATED, '717890': SPANISH_ONLY}))
        self.assertEqual(later.items, result.items)
        self.assertEqual(later.errors, [])

    def test_lookups_that_take_too_long_are_given_up(self):
        self.after_the_first_run()
        self.module.LOOKUP_SECONDS = 0.2
        release = threading.Event()
        self.addCleanup(release.set)
        slow = lambda: (release.wait(5), TRANSLATED)[1]
        started = time.monotonic()
        result = self.run_module(Site({'718683': slow, '717890': SPANISH_ONLY}))
        self.assertLess(time.monotonic() - started, 3)
        self.assertEqual(result.items[1], AS_BEFORE[1])
        self.assertEqual(result.errors, [('English pages', '1 of 2 not read, posted as before: no answer in time')])

    def test_a_node_no_feed_has_served_for_30_days_is_forgotten(self):
        old = time.time() - 31 * 86400
        self.after_the_first_run({'1': {'es': 'x', 'seen': old},
                                  '718683': {'es': FEED[1].title, 'title': 'Kept', 'link': ADVISORY_EN, 'seen': old}})
        site = Site({'717890': SPANISH_ONLY})
        result = self.run_module(site)
        self.assertEqual(result.items[1][1], f'CERT ES: [Kept]({ADVISORY_EN})')
        self.assertEqual(site.asked, ['https://www.incibe.es/en/node/717890'])
        self.assertEqual(sorted(self.known()), ['717890', '718683', '718994'])

    def test_what_cannot_be_kept_is_posted_as_before(self):
        self.after_the_first_run()
        def save_known(path, known, now):
            raise OSError('Read-only file system')
        self.module.save_known = save_known
        result = self.run_module(Site({'718683': TRANSLATED, '717890': SPANISH_ONLY}))
        self.assertEqual(result.items, AS_BEFORE)
        self.assertEqual(result.errors, [('English pages', 'not kept, posted as before: OSError: Read-only file system')])


if __name__ == '__main__':
    unittest.main()
