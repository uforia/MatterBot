"""ewa writes NVD's record of a CVE to a Wiki.js page, and makes a PDF of that page.

Wiki.js's answers are shaped as its v2 GraphQL schema and resolvers give them
(server/graph/schemas/page.graphql, server/helpers/graph.js): `pages.create`
answers with a responseResult whose `succeeded` says whether the page was made,
and a query the schema rejects is answered with `errors`. NVD's are shaped as
its CVE API 2.0 answers a `cveId` query.
"""

import contextlib
import importlib
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

CVE = 'CVE-2021-44228'
CONFIGURED = {'APIURL': {'ewa': {'url': 'https://wiki.example.org/', 'token': 'probe-token'},
                         'nvd': {'url': 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='}},
              'TAGS': '"advisory", "cve"', 'EWAHEADER': 'Example advisory'}
CREATED = {'data': {'pages': {'create': {
    'responseResult': {'succeeded': True, 'errorCode': 0, 'slug': 'ok', 'message': 'Page created successfully.'},
    'page': {'id': 7, 'path': 'home/' + CVE, 'title': CVE}}}}}
DUPLICATE = {'data': {'pages': {'create': {'responseResult': {
    'succeeded': False, 'errorCode': 6002, 'slug': 'PageDuplicateCreate',
    'message': 'Cannot create this page because an entry already exists at the same path.'}, 'page': None}}}}


def _record(**extra):
    record = {
        'id': CVE,
        'descriptions': [{'lang': 'es', 'value': 'Otra'}, {'lang': 'en', 'value': 'Log4j JNDI | lookups'}],
        'metrics': {
            'cvssMetricV31': [
                {'source': 'cna@example.org', 'type': 'Secondary', 'exploitabilityScore': 1.2, 'impactScore': 1.4,
                 'cvssData': {'baseScore': 5.0, 'baseSeverity': 'MEDIUM', 'vectorString': 'CVSS:3.1/AV:L'}},
                {'source': 'nvd@nist.gov', 'type': 'Primary', 'exploitabilityScore': 3.9, 'impactScore': 3.6,
                 'cvssData': {'baseScore': 10.0, 'baseSeverity': 'CRITICAL', 'vectorString': 'CVSS:3.1/AV:N'}}],
            'cvssMetricV2': [{'type': 'Primary', 'baseSeverity': 'HIGH', 'exploitabilityScore': 10.0,
                              'impactScore': 6.4, 'cvssData': {'baseScore': 9.3}}]},
        'configurations': [{'nodes': [{'cpeMatch': [
            {'vulnerable': True, 'criteria': 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*'},
            {'vulnerable': True, 'criteria': 'cpe:2.3:a:example:cloud_manager:1.0:*:*:*:*:*:*:*'},
            {'vulnerable': True, 'criteria': 'cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*'},
            {'vulnerable': False, 'criteria': 'cpe:2.3:o:example:operating_system:-:*:*:*:*:*:*:*'},
            {'vulnerable': True, 'criteria': 'not a cpe'}]}]}],
        'references': [{'url': 'https://logging.apache.org/log4j/2.x/security.html'},
                       {'url': 'https://logging.apache.org/log4j/2.x/security.html'},
                       {'url': 'https://example.org/a b'}],
    }
    record.update(extra)
    return record


def _nvd(*records):
    records = records or (_record(),)
    return {'resultsPerPage': len(records), 'startIndex': 0, 'totalResults': len(records), 'format': 'NVD_CVE',
            'version': '2.0', 'vulnerabilities': [{'cve': record} for record in records]}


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


@contextlib.contextmanager
def _modules(**modules):
    saved = {name: sys.modules.get(name) for name in modules}
    sys.modules.update(modules)
    try:
        yield
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


def _printers(made, pdf=b'%PDF-1.7 made'):
    """pypandoc and WeasyPrint, writing down what they are asked; WeasyPrint makes `pdf`."""
    def convert_text(content, to, format=None, extra_args=None):
        made.append(('pandoc', content, to, format, extra_args))
        return ('<section id="part-one" class="level2"><h2>Part one</h2><p>text</p></section>'
                '<section id="part-two" class="level2"><h2>Part two</h2></section>')

    class CSS(object):
        def __init__(self, filename=None, base_url=None):
            made.append(('css', filename, base_url))

    class HTML(object):
        def __init__(self, string=None, base_url=None):
            made.append(('html', string, base_url))

        def write_pdf(self, stylesheets=None):
            made.append(('pdf', [type(sheet).__name__ for sheet in stylesheets]))
            return pdf
    return types.SimpleNamespace(convert_text=convert_text), types.SimpleNamespace(CSS=CSS, HTML=HTML)


def _run(params, wiki=(), nvd=None, settings=CONFIGURED, raises=None, pdf=b'%PDF-1.7 made'):
    """process(params) with NVD answering `nvd` ((status, payload)) and Wiki.js the (status, payload) of `wiki`
    in turn. Returns (reply text, the reply, [the requests], [what pandoc and WeasyPrint were asked])."""
    sent, made, answers = [], [], list(wiki)
    pandoc, weasyprint = _printers(made, pdf)
    with harness._isolated(REPO_ROOT), _modules(pypandoc=pandoc, weasyprint=weasyprint):
        command = importlib.import_module('commands.ewa.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, json.loads(json.dumps(value)))
        requests = sys.modules['requests']

        def get(url, **kwargs):
            sent.append(('GET', url, kwargs))
            if raises:
                raise getattr(requests, raises)('refused')
            return Answer(*(nvd or (200, _nvd())))

        def post(url, data=None, **kwargs):
            sent.append(('POST', url, json.loads(data), kwargs))
            return Answer(*answers.pop(0))
        requests.get, requests.post = get, post
        reply = command.process('@ewa', 'debug', 'alice', list(params), [], None)
    return '\n'.join(m['text'] for m in to_legacy(reply)['messages']), reply, sent, made


def _rows(content):
    return [line for line in content.split('\n') if line.startswith('| **')]


class CreateTest(unittest.TestCase):

    def test_the_page_is_made_and_shown(self):
        text, reply, sent, _ = _run(['create', CVE.lower()], [(200, CREATED)])
        self.assertEqual(sent[0][:2], ('GET', 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + CVE))
        method, url, body, kwargs = sent[1]
        self.assertEqual((method, url), ('POST', 'https://wiki.example.org/graphql'))
        self.assertFalse(kwargs['allow_redirects'])
        self.assertEqual(kwargs['headers']['Authorization'], 'Bearer probe-token')
        self.assertIn('$tags: [String]!', body['query'])
        variables = body['variables']
        self.assertEqual({k: variables[k] for k in ('editor', 'isPublished', 'isPrivate', 'locale', 'path', 'tags', 'title')},
                         {'editor': 'markdown', 'isPublished': True, 'isPrivate': False, 'locale': 'en',
                          'path': 'home/' + CVE, 'tags': ['advisory', 'cve', CVE], 'title': CVE})
        self.assertEqual(variables['description'], 'Log4j JNDI | lookups')
        self.assertEqual(reply['source'], 'Early Warning / Advisory')
        section = reply['responses'][0]
        self.assertEqual(section['preamble'], f"Wiki.js page created for `{CVE}`, from NVD's record:")
        self.assertEqual(section['records'][0]['fields'], [
            {'name': 'CVE', 'value': CVE},
            {'name': 'Page', 'value': f'[{CVE}](https://wiki.example.org/en/home/{CVE})', 'stixtype': 'x-mb:markdown'},
            {'name': 'CVSS v3.1', 'value': '10.0 / CRITICAL'},
            {'name': 'Products', 'value': 2},
            {'name': 'References', 'value': 2}])
        self.assertIn(f'[{CVE}](https://wiki.example.org/en/home/{CVE})', text)

    def test_the_page_content(self):
        _, _, sent, _ = _run(['create', CVE], [(200, CREATED)])
        content = sent[1][2]['variables']['content']
        rows = _rows(content)
        self.assertEqual(rows[0], '| **Description** | Log4j JNDI \\| lookups |')
        self.assertEqual(rows[2:], [
            '| **Revision** | 1.0 |',
            '| **CVSS Score** | 10.0 (CRITICAL) |',
            '| **Chance** | high |',
            '| **Impact** | medium |',
            '| **CVSS String** | CVSS:3.1/AV:N |',
            '| **Product(s)** | Cloud Manager, Log4J |',
            '| **Reference(s)** | [https://logging.apache.org/log4j/2.x/security.html]'
            '(https://logging.apache.org/log4j/2.x/security.html), https://example.org/a b |'])
        self.assertTrue(content.startswith('\n# **Example advisory**\n\n## **Vulnerability**: ' + CVE))
        self.assertIn('\n# Questions / Remarks\n\n1) FAQ 1', content)
        self.assertIn('\n\n# Disclaimer\n', content)

    def test_chance_and_impact_per_cvss_version(self):
        v2 = _record(metrics={'cvssMetricV2': [{'baseSeverity': 'MEDIUM', 'exploitabilityScore': 3.9, 'impactScore': 6.9,
                                                'cvssData': {'baseScore': 5.0}}]})
        v4 = _record(metrics={'cvssMetricV40': [{'cvssData': {'baseScore': 9.3, 'baseSeverity': 'CRITICAL',
                                                              'vectorString': 'CVSS:4.0/AV:N'}}]})
        none = _record(metrics={})
        expected = {
            'v2': ['| **CVSS Score** | 5.0 (MEDIUM) |', '| **Chance** | low |', '| **Impact** | medium |',
                   '| **CVSS String** | Unknown |'],
            'v4': ['| **CVSS Score** | 9.3 (CRITICAL) |', '| **CVSS String** | CVSS:4.0/AV:N |'],
            'none': ['| **CVSS Score** | Unknown (N/A) |', '| **CVSS String** | Unknown |'],
        }
        for label, record in (('v2', v2), ('v4', v4), ('none', none)):
            _, reply, sent, _ = _run(['create', CVE], [(200, CREATED)], nvd=(200, _nvd(record)))
            rows = _rows(sent[1][2]['variables']['content'])
            self.assertEqual([r for r in rows if 'CVSS' in r or 'Chance' in r or 'Impact' in r], expected[label], label)
        self.assertEqual(reply['responses'][0]['records'][0]['fields'][2], {'name': 'CVSS', 'value': 'unknown'})

    def test_a_long_description_fits_wiki_js(self):
        long = 'x' * 300
        _, _, sent, _ = _run(['create', CVE], [(200, CREATED)],
                             nvd=(200, _nvd(_record(descriptions=[{'lang': 'en', 'value': long}]))))
        variables = sent[1][2]['variables']
        self.assertEqual(variables['description'], 'x' * 254 + '…')
        self.assertIn('| **Description** | ' + long + ' |', variables['content'])

    def test_wiki_js_did_not_make_the_page(self):
        text, _, _, _ = _run(['create', CVE], [(200, DUPLICATE)])
        self.assertEqual(text, f'Wiki.js did not create the page for `{CVE}`: '
                               '`Cannot create this page because an entry already exists at the same path.`.')

    def test_wiki_js_answers_with_errors(self):
        errors = {'errors': [{'message': 'Variable "$tags" got invalid value `x`;\nExpected type String.'}]}
        text, _, _, _ = _run(['create', CVE], [(400, errors)])
        self.assertEqual(text, 'Wiki.js refused the request: `Variable  $tags  got invalid value  x ;Expected type String.`.')

    def test_wiki_js_answers_with_another_status(self):
        for status, payload in ((502, '<html>Bad gateway</html>'), (301, {}), (500, CREATED)):
            text, _, _, _ = _run(['create', CVE], [(status, payload)])
            self.assertEqual(text, f'Wiki.js answered HTTP {status}.')

    def test_wiki_js_answers_without_data(self):
        for payload in ({'data': None}, '<html>login</html>', ['data']):
            text, _, _, _ = _run(['create', CVE], [(200, payload)])
            self.assertEqual(text, 'Wiki.js answered without data.')

    def test_nvd_has_no_record(self):
        for nvd in ((200, {'resultsPerPage': 0, 'totalResults': 0, 'vulnerabilities': []}),
                    (200, _nvd(_record(id='CVE-2021-45046')))):
            text, _, sent, _ = _run(['create', CVE], nvd=nvd)
            self.assertEqual(text, f'`{CVE}` does not exist in the NVD.')
            self.assertEqual(len(sent), 1)

    def test_nvd_refuses(self):
        text, _, _, _ = _run(['create', CVE], nvd=(403, {}))
        self.assertEqual(text, 'NVD answered HTTP 403 (it limits requests without an API key).')
        text, _, _, _ = _run(['create', CVE], nvd=(200, {'message': 'odd'}))
        self.assertEqual(text, 'NVD gave an answer this module does not know.')

    def test_a_failed_request_is_logged_not_shown(self):
        text, _, _, _ = _run(['create', CVE], raises='RequestException')
        self.assertEqual(text, 'The EWA command failed; see the bot log for details.')


class PdfTest(unittest.TestCase):

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        (self.folder / 'header.html').write_text('<html><body><h1>%title%</h1><h2>%subtitle%</h2><!-- TOC -->')
        (self.folder / 'footer.html').write_text('</body></html>')
        (self.folder / 'style.css').write_text('body { font-family: serif; }')
        self.settings = dict(CONFIGURED, HTMLHEADER=str(self.folder / 'header.html'),
                             HTMLFOOTER=str(self.folder / 'footer.html'), HTMLCSS=str(self.folder / 'style.css'),
                             HTMLTEMPLATEDIR=str(self.folder), HTMLTOC='<nav>%TOC%</nav>')

    def _pdf(self, wiki, cve=CVE, pdf=b'%PDF-1.7 made'):
        return _run(['pdf', cve], wiki, settings=self.settings, pdf=pdf)

    def test_the_page_as_a_pdf(self):
        listed = {'data': {'pages': {'list': [{'id': 3, 'title': 'Home'}, {'id': '7', 'title': CVE},
                                              {'id': 9, 'title': CVE}]}}}
        single = {'data': {'pages': {'single': {'content': '## Part one\n\ntext'}}}}
        text, reply, sent, made = self._pdf([(200, listed), (200, single)])
        self.assertIn('query Pages', sent[0][2]['query'])
        self.assertEqual(sent[1][2]['variables'], {'id': 9})
        self.assertEqual(reply['responses'], [{'preamble': f'PDF of the Wiki.js page for `{CVE}`.'}])
        self.assertEqual(reply['uploads'], [{'filename': CVE + '.pdf', 'bytes': b'%PDF-1.7 made'}])
        kinds = {item[0]: item for item in made}
        self.assertEqual(kinds['pandoc'][1:], ('## Part one\n\ntext', 'html', 'markdown',
                                                ['--section-divs', '--number-offset=0']))
        self.assertEqual(kinds['css'][1:], (str(self.folder / 'style.css'), str(self.folder) + '/'))
        html, base = kinds['html'][1:]
        self.assertTrue(base.endswith('/commands/ewa/'))
        # As on main, every heading closes a section: the template's own too.
        self.assertIn('<h1>Example advisory</h1></section><h2>CVE-2021-44228</h2></section>', html)
        self.assertIn('<h2>Part one</h2></section>', html)
        self.assertIn('<nav><div class="entry"><div class="left"><a href="#part-one" class="toctext">', html)
        self.assertIn('href="#part-two"', html)
        self.assertEqual(kinds['pdf'][1], ['CSS'])

    def test_an_empty_pdf_is_not_uploaded(self):
        listed = {'data': {'pages': {'list': [{'id': 7, 'title': CVE}]}}}
        single = {'data': {'pages': {'single': {'content': 'text'}}}}
        text, reply, _, _ = self._pdf([(200, listed), (200, single)], pdf=b'')
        self.assertEqual(text, f'WeasyPrint made an empty PDF of the Wiki.js page for `{CVE}`.')
        self.assertNotIn('uploads', reply)

    def test_no_page_yet(self):
        listed = {'data': {'pages': {'list': [{'id': 3, 'title': 'Home'}]}}}
        text, _, sent, made = self._pdf([(200, listed)])
        self.assertEqual(text, f'There is no Wiki.js page for `{CVE}` yet: make one with `@ewa create {CVE}`.')
        self.assertEqual((len(sent), made), (1, []))

    def test_a_page_without_content(self):
        listed = {'data': {'pages': {'list': [{'id': 7, 'title': CVE}]}}}
        text, _, _, _ = self._pdf([(200, listed), (200, {'data': {'pages': {'single': {'content': ' '}}}})])
        self.assertEqual(text, f'The Wiki.js page for `{CVE}` has no content.')

    def test_wiki_js_refuses(self):
        text, _, _, _ = self._pdf([(200, {'errors': [{'message': 'Forbidden'}], 'data': {'pages': {'list': None}}})])
        self.assertEqual(text, 'Wiki.js refused the request: `Forbidden`.')

    def test_templates_missing(self):
        self.settings['HTMLFOOTER'] = str(self.folder / 'missing.html')
        text, _, sent, _ = self._pdf([])
        self.assertIn('EWA cannot make PDFs: its template files are missing', text)
        self.assertIn('missing.html', text)
        self.assertEqual(sent, [])


class ProcessTest(unittest.TestCase):

    def test_usage(self):
        for params in ([], ['create'], ['delete', CVE]):
            text, _, sent, _ = _run(params)
            self.assertIn('Please choose to `create` a Wiki.js page for a CVE', text)
            self.assertEqual(sent, [])

    def test_not_a_cve(self):
        for cve in ('CVE-21-1', 'CVE-2021-44228x', 'CVE-2021-44228\n'):
            text, _, sent, _ = _run(['create', cve])
            self.assertEqual(text, 'Please specify the CVE number, e.g.: `CVE-2023-20855`!')
            self.assertEqual(sent, [])

    def test_placeholders_are_refused(self):
        for config in ({'url': "<your WikiJS instance's URL here>", 'token': 'x'},
                       {'url': 'https://wiki.example.org', 'token': "<your WikiJS' API token here>"}, {}):
            settings = dict(CONFIGURED, APIURL={'ewa': config})
            text, _, sent, _ = _run(['create', CVE], settings=settings)
            self.assertEqual(text, 'EWA is not configured. Set the Wiki.js `url` and `token` in `settings.py`.')
            self.assertEqual(sent, [])


if __name__ == '__main__':
    unittest.main()
