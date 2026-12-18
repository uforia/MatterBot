"""Text from an API must stay inside the cell or code span a module puts it in (#430).

tests/test_command_output_safety.py judges a module on an answer recorded from its
API, and recording one takes a key for that API. The files in
tests/fixtures/synthetic/<module>[.<case>].json are answers built instead from the
fields a module reads:

    {"query": "8.8.8.8", "answer": {...}, "reply": "...", "unreached": {"field": "why"},
     "settings": {"CACHE": "{tmp}/cache.json"}}

`settings` sets module settings for the test (any JSON value: a whole `APIURL`
for a module that refuses its placeholder host); `{tmp}` in a string is a new, empty
folder for each answer, so a module that keeps the API's answer in a file (a
catalog it downloads once) writes it there, and reads the answer under test.
`params`, when given, are the words of the command instead of the one `query`
(`["sw", "openssl"]`). With `"raw": true` the answer is a string, sent as the
response's text instead of as JSON, for a module that reads plain text; `json()`
parses that text, as in `requests`, so a module that falls back to it gets there. With
`"routes": true` the answer maps a part of a URL to the answer for requests to it,
for a module that asks two services (a request no part matches gets `{}`).
`without` names packages the module must not find, so a reply does not depend on
whether they are installed (`attackmatrix` draws its graph only with `graphviz`).
`fakes` names stand-ins for what a module asks other than a web API (see FAKES):
`tool`, a command-line tool whose output is the answer; `certificate`, a TLS
server whose certificate is the answer, read through a stand-in for `cryptography`; `tldextract`, the package; `pypandoc`
and `weasyprint`, empty, for `ewa`, whose PDF path alone uses them; `pandas`, the
three calls `grayhat` makes; `azuresearch`, an Azure AI Search client that answers
`wikijs` with the answer, the pages its index found; `feedstore`, the feed store, whose
search answers `feedsearch` with the answer's `posts` and `total`.
`module` sets module globals before each answer, as `settings` sets settings, for a
module that keeps an API's answer between commands (`cyberthreat`'s actor list).
`status` is the HTTP status of every response (200 when not given), for the reply a
module gives when its API refuses. `keys` lists the objects of the answer, as paths
(`[["records"]]`), whose keys the module shows (`validin`'s record types): each of
their keys is renamed in turn as well, and named `<path>.<key> (key)`.

Lines inside a code block are left alone, as R1 leaves them: there a quote or a
heading is text. What a value must not do there is open or close a block, so a
reply may not have more fence lines than the ordinary one.

Every string in the answer is replaced in turn, once by the hostile text of R1 in
test_command_output_safety (a backtick, a mention, a link, a pipe, a newline) and
once by the text #430 names: a fence, a forged quote, a heading and a lone
backtick. Neither may end its code span, add a line, add a table cell or post a
mention or a link. `reply` is what the module answers to the answer as given, so
that ordinary text reads the same as before. Every string must reach the reply,
unless `unreached` names it and says why: a field that stops reaching it is one
this test stopped checking, or a reply the module lost.

When a module's rendering changes on purpose, write its new reply into `reply`.

The answers recorded from live APIs for R1 (tests/fixtures/commands/<module>.json and
tests/fixtures/virustotal/) go through the same replacements, for text only: their
replies are not pinned, and a field need not reach the reply.
"""

import contextlib
import datetime
import hashlib
import importlib
import ipaddress
import json
import shutil
import ssl
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_command_output_safety as safety  # noqa: E402

SYNTHETIC = safety.REPO_ROOT / 'tests' / 'fixtures' / 'synthetic'
MARKDOWN = 'ZQ5\n```\n>forged\n#h1\n` ZQ6'
# What follows each newline in MARKDOWN: a line that starts with one is a line the
# value added. (A module may add a row of its own for a new value: that is not one.)
# Its fence line is counted instead: see fences().
LINE_STARTS = ('>forged', '#h1', '` zq6')


@contextlib.contextmanager
def _patched(owner, **attributes):
    saved = {name: getattr(owner, name) for name in attributes}
    for name, value in attributes.items():
        setattr(owner, name, value)
    try:
        yield
    finally:
        for name, value in saved.items():
            setattr(owner, name, value)


@contextlib.contextmanager
def _module(name, module):
    saved = sys.modules.get(name)
    sys.modules[name] = module
    try:
        yield
    finally:
        if saved is None:
            sys.modules.pop(name, None)
        else:
            sys.modules[name] = saved


def _tool(wire):
    """A command-line tool on PATH. It writes the answer as JSON to the file `--json` names
    (`ghunt`), or prints it: a list as JSON lines (`httpx -json`), text as it is. `-version` is
    answered as ProjectDiscovery's tools answer it."""
    def run(argv, *args, **kwargs):
        argv = [str(arg) for arg in argv]
        if '-version' in argv:
            return subprocess.CompletedProcess(argv, 0, '', 'Current Version: v0.0.0\n')
        answer = wire.payload
        if '--json' in argv:
            Path(argv[argv.index('--json') + 1]).write_text(json.dumps(answer))
            return subprocess.CompletedProcess(argv, 0, '', '')
        lines = answer if isinstance(answer, list) else [answer]
        printed = ''.join((line if isinstance(line, str) else json.dumps(line)) + '\n' for line in lines)
        return subprocess.CompletedProcess(argv, 0, printed, '')
    stack = contextlib.ExitStack()
    stack.enter_context(_patched(shutil, which=lambda name, *args, **kwargs: '/usr/local/bin/' + Path(name).name))
    stack.enter_context(_patched(subprocess, run=run))
    return stack


def _certificate(wire):
    """A TLS server whose certificate is the answer, read through a stand-in for `cryptography`: the "PEM"
    passed between the two is the answer as JSON. `subject` and `issuer` are lists of [type, value]
    pairs (`CN`, `O`), `dns` and `ip` the alternative names, `not_before` and `not_after` seconds since
    1970 and `serial` a number; the fingerprints are digests of that JSON."""
    class ExtensionNotFound(Exception):
        pass

    class DuplicateExtension(Exception):
        pass

    class Name(object):
        def __init__(self, pairs):
            self.pairs = [tuple(pair) for pair in pairs or ()]

        def get_attributes_for_oid(self, oid):
            return [types.SimpleNamespace(value=value) for kind, value in self.pairs if kind == oid]

        def rfc4514_string(self):
            return ','.join('%s=%s' % pair for pair in reversed(self.pairs))

        def __eq__(self, other):
            return isinstance(other, Name) and self.pairs == other.pairs

    def load_pem_x509_certificate(data):
        answer = json.loads(data)
        # An IP address in a certificate is 4 or 16 bytes: an answer's string that is no address is no certificate.
        names = {'DNSName': list(answer.get('dns') or ()),
                 'IPAddress': [ipaddress.ip_address(address) for address in answer.get('ip') or ()]}

        def get_extension_for_class(kind):
            if not any(names.values()):
                raise ExtensionNotFound('no subjectAltName')
            return types.SimpleNamespace(value=types.SimpleNamespace(get_values_for_type=lambda of: names[of]))

        def moment(seconds):
            return datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
        return types.SimpleNamespace(
            subject=Name(answer.get('subject')), issuer=Name(answer.get('issuer')),
            extensions=types.SimpleNamespace(get_extension_for_class=get_extension_for_class),
            not_valid_before_utc=moment(answer['not_before']), not_valid_after_utc=moment(answer['not_after']),
            serial_number=answer['serial'],
            fingerprint=lambda algorithm: hashlib.new(algorithm.name, data, usedforsecurity=False).digest())

    x509 = types.SimpleNamespace(
        load_pem_x509_certificate=load_pem_x509_certificate, SubjectAlternativeName='SubjectAlternativeName',
        DNSName='DNSName', IPAddress='IPAddress', ExtensionNotFound=ExtensionNotFound,
        DuplicateExtension=DuplicateExtension,
        oid=types.SimpleNamespace(NameOID=types.SimpleNamespace(COMMON_NAME='CN', ORGANIZATION_NAME='O')))
    hashes = types.SimpleNamespace(SHA1=lambda: types.SimpleNamespace(name='sha1'),
                                   SHA256=lambda: types.SimpleNamespace(name='sha256'))
    primitives = types.SimpleNamespace(hashes=hashes)
    hazmat = types.SimpleNamespace(primitives=primitives)
    parts = {'cryptography': types.SimpleNamespace(x509=x509, hazmat=hazmat), 'cryptography.x509': x509,
             'cryptography.x509.oid': x509.oid, 'cryptography.hazmat': hazmat,
             'cryptography.hazmat.primitives': primitives, 'cryptography.hazmat.primitives.hashes': hashes}
    stack = contextlib.ExitStack()
    for name, module in parts.items():
        stack.enter_context(_module(name, module))
    stack.enter_context(_patched(ssl, get_server_certificate=lambda address, *args, **kwargs: json.dumps(wire.payload)))
    return stack


def _tldextract(wire):
    """tldextract without its public-suffix list: a name's registered domain is its last two labels."""
    def extract(name):
        labels = str(name).split('.')
        return types.SimpleNamespace(top_domain_under_public_suffix='.'.join(labels[-2:]) if len(labels) > 1 else '')
    return _module('tldextract', types.SimpleNamespace(TLDExtract=lambda **options: extract))


class _Frame:
    """pandas' DataFrame for `grayhat`: the three calls it makes, and a CSV that is not pandas' own."""
    def __init__(self, rows):
        self.rows = list(rows)

    def sort_values(self, by):
        return _Frame(sorted(self.rows, key=lambda row: str(row.get(by))))

    def to_csv(self, output, index=False):
        output.write('\n'.join(','.join(str(v) for v in row.values()) for row in self.rows))


def _pandas(wire):
    return _module('pandas', types.SimpleNamespace(DataFrame=_Frame))


@contextlib.contextmanager
def _azuresearch(wire):
    """Azure AI Search for `wikijs`: a search answers with the answer, the pages the index found."""
    class SearchClient:
        def __init__(self, **kwargs):
            pass

        def search(self, search_text=None, **kwargs):
            return json.loads(json.dumps(wire.payload))
    parts = {'azure': types.SimpleNamespace(), 'azure.core': types.SimpleNamespace(),
             'azure.core.credentials': types.SimpleNamespace(AzureKeyCredential=lambda key: key),
             'azure.search': types.SimpleNamespace(),
             'azure.search.documents': types.SimpleNamespace(SearchClient=SearchClient)}
    with contextlib.ExitStack() as stack:
        for name, module in parts.items():
            stack.enter_context(_module(name, module))
        yield


def _feedstore(wire):
    """The feed store for `feedsearch`: a search answers with the answer's posts and their total."""
    import feedstore

    def search(value, limit=10, **kwargs):
        answer = json.loads(json.dumps(wire.payload))
        return answer['posts'][:limit], answer['total']
    return _module('feedstore', types.SimpleNamespace(
        search=search, configured_days=lambda: 90, canonical=feedstore.canonical,
        Unavailable=feedstore.Unavailable))


def _unused(name):
    """A package only another path of the module uses: there, empty, so that the module loads."""
    return lambda wire: _module(name, types.SimpleNamespace())


FAKES = {'tool': _tool, 'feedstore': _feedstore, 'certificate': _certificate, 'tldextract': _tldextract,
         'pypandoc': _unused('pypandoc'), 'weasyprint': _unused('weasyprint'),
         'pandas': _pandas, 'azuresearch': _azuresearch}


def fixtures():
    return [(path.stem, json.loads(path.read_text())) for path in sorted(SYNTHETIC.glob('*.json'))]


def with_value(answer, path, value):
    """The answer with the string at `path` replaced; a raw answer is that string."""
    return value if not path else safety._with_value(answer, path, value)


def with_key(answer, path, key, value):
    """The answer with `key` of the object at `path` renamed to `value`, in its place."""
    answer = json.loads(json.dumps(answer))
    target = answer
    for part in path:
        target = target[part]
    renamed = {(value if name == key else name): item for name, item in target.items()}
    target.clear()
    target.update(renamed)
    return answer


def fields(fixture):
    """(name, the answer with that field replaced by a given text) for every string and listed key."""
    answer = fixture['answer']
    found = [('.'.join(map(str, path)), lambda text, path=path: with_value(answer, path, text))
             for path in safety._string_paths(answer)]
    for path in fixture.get('keys') or ():
        target = answer
        for part in path:
            target = target[part]
        found += [('.'.join(map(str, [*path, key])) + ' (key)', lambda text, path=path, key=key: with_key(answer, path, key, text))
                  for key in target]
    return found


def replies(name, fixture, answers):
    """The module's reply to each answer: (text, the exception process() raised or None)."""
    text_property, json_method, request = safety._Response.text, safety._Response.json, safety._Wire.request
    if fixture.get('raw'):
        safety._Response.text = property(lambda response: response._payload if isinstance(response._payload, str)
                                         else text_property.fget(response))
        safety._Response.json = lambda response, **kwargs: (json.loads(response._payload) if isinstance(response._payload, str)
                                                            else json_method(response, **kwargs))
    if fixture.get('routes'):
        def routed(wire, method, url, headers=None, **kwargs):
            # Set on the response, not on the wire: a module may ask from several threads.
            response = request(wire, method, url, headers=headers, **kwargs)
            response._payload = next((value for part, value in wire.payload.items() if part in str(url)), {})
            return response
        safety._Wire.request = routed
    hidden = {package: sys.modules.get(package) for package in fixture.get('without') or ()}
    sys.modules.update({package: None for package in hidden})  # `import package` then raises ImportError
    try:
        return _replies(name, fixture, answers)
    finally:
        safety._Response.text, safety._Response.json, safety._Wire.request = text_property, json_method, request
        for package, module in hidden.items():
            if module is None:
                sys.modules.pop(package, None)
            else:
                sys.modules[package] = module


def _replies(name, fixture, answers):
    with safety._isolated(safety.REPO_ROOT) as wire, tempfile.TemporaryDirectory() as tmp, \
            contextlib.ExitStack() as fakes:
        for fake in fixture.get('fakes') or ():
            fakes.enter_context(FAKES[fake](wire))  # before the import: a module may import what it fakes
        importlib.import_module('commands.cmdutils')
        cmd = importlib.import_module(f"commands.{name.split('.')[0]}.command")
        safety._set_keys(cmd.settings)
        bind = (getattr(cmd.settings, 'BINDS', None) or ['@probe'])[0]
        process = cmd.process
        if fixture.get('params'):
            def process(command, channel, username, params, files, conn):
                return cmd.process(command, channel, username, list(fixture['params']), files, conn)
        out = []
        for i, answer in enumerate(answers):
            folder = Path(tmp) / str(i)
            folder.mkdir()
            for key, value in (fixture.get('settings') or {}).items():
                if isinstance(value, str):
                    value = value.replace('{tmp}', str(folder))
                setattr(cmd.settings, key, json.loads(json.dumps(value)))
            for key, value in (fixture.get('module') or {}).items():
                setattr(cmd, key, json.loads(json.dumps(value)))
            text, _, crash = safety._call(process, bind, wire, fixture['query'], status=fixture.get('status', 200), payload=answer)
            out.append((text, crash))
        return out


def fences(text):
    return sum(1 for line in text.split('\n') if safety.FENCE.match(line.lstrip()))


def breakouts(text, ordinary=None):
    """What a hostile value did to the reply that it should not have."""
    problems, _ = safety._escapes(text)
    if ordinary is not None and fences(text) > fences(ordinary):
        problems.append('opens or closes a code block')
    fenced = False
    for line in text.split('\n'):
        if safety.FENCE.match(line.lstrip()):
            fenced = not fenced
            continue
        if fenced:
            continue
        problems.extend(f'starts a line with {start!r}' for start in LINE_STARTS
                        if line.lstrip().lower().startswith(start))
        if safety.CODE_SPAN.sub('', line).count('`') % 2:
            problems.append('ends a code span (an odd number of backticks on a line)')
    return sorted(set(problems))


class SyntheticAnswerTests(unittest.TestCase):
    def test_there_are_synthetic_answers(self):
        self.assertTrue(fixtures(), f'no fixtures in {SYNTHETIC}')

    def test_an_ordinary_answer_reads_as_before(self):
        for name, fixture in fixtures():
            with self.subTest(fixture=name):
                [(text, crash)] = replies(name, fixture, [fixture['answer']])
                self.assertIsNone(crash)
                self.assertEqual(fixture['reply'], text)
                self.assertEqual([], breakouts(text), 'the ordinary reply itself')

    def test_text_from_the_api_stays_in_its_place(self):
        for name, fixture in fixtures():
            found = fields(fixture)
            answers = [replace(payload) for _, replace in found for payload in (safety.HOSTILE, MARKDOWN)]
            with self.subTest(fixture=name, step='the module answers'):
                results = None
                results = replies(name, fixture, answers)  # a module that cannot be loaded fails here, alone
            if results is None:
                continue
            reached = set()
            expected = set(fixture.get('unreached', {}))
            # A marker the ordinary reply already holds (an answer hostile in a key) tells nothing.
            marks = [mark for mark in ('zq1', 'zq2', 'zq4', 'zq5', 'zq6') if mark not in fixture['reply'].lower()]
            for (field, payload), (text, crash) in zip([(f, h) for f, _ in found for h in ('R1', '#430')], results):
                with self.subTest(fixture=name, field=field, payload=payload):
                    self.assertIsNone(crash)
                    self.assertEqual([], breakouts(text, fixture['reply']))
                    if any(mark in text.lower() for mark in marks):
                        reached.add(field)
            with self.subTest(fixture=name):
                self.assertEqual(sorted(expected), sorted({field for field, _ in found} - reached),
                                 'the fields hostile text does not reach, against those `unreached` names')


# Recorded answers a module keeps in a folder of its own, checked here but not by R0-R4 in
# the harness: virustotal and cyberthreat have several shapes of answer; onionlookup declares domains and
# URLs so that `@ioc` sends it onion addresses, and asks nothing about example.com (R4).
MODULE_FIXTURES = ('virustotal', 'onionlookup', 'cyberthreat')


def recorded():
    """The answers recorded from live APIs, as (module, label, fixture)."""
    found = [(path.stem, path.name, path) for path in sorted(safety.FIXTURES.glob('*.json'))]
    for module in MODULE_FIXTURES:
        found += [(module, f'{module}/{path.name}', path)
                  for path in sorted((safety.REPO_ROOT / 'tests' / 'fixtures' / module).glob('*.json'))]
    return [(module, label, json.loads(path.read_text())) for module, label, path in found]


class RecordedAnswerTests(unittest.TestCase):
    def test_there_are_recorded_answers(self):
        self.assertTrue(recorded(), f'no fixtures in {safety.FIXTURES}')

    def test_every_folder_of_recorded_answers_is_read(self):
        # A module's own folder of {"query", "answer"} files is checked only when MODULE_FIXTURES names it.
        fixtures = safety.REPO_ROOT / 'tests' / 'fixtures'
        for folder in sorted(path for path in fixtures.iterdir() if path.is_dir() and path.name not in ('commands', 'synthetic')):
            answers = [path for path in folder.glob('*.json')
                       if isinstance(json.loads(path.read_text()), dict) and {'query', 'answer'} <= set(json.loads(path.read_text()))]
            with self.subTest(folder=folder.name):
                self.assertEqual(bool(answers), folder.name in MODULE_FIXTURES)

    def test_text_from_the_api_stays_in_its_place(self):
        for module, label, fixture in recorded():
            paths = list(safety._string_paths(fixture['answer']))
            answers = [fixture['answer']] + [with_value(fixture['answer'], path, payload)
                                             for path in paths for payload in (safety.HOSTILE, MARKDOWN)]
            with self.subTest(fixture=label, step='the module answers'):
                results = None
                try:
                    results = replies(module, fixture, answers)  # a module that cannot be loaded fails here, alone
                except ImportError as error:
                    missing = safety.missing_preloaded(error)
                    if not missing:
                        raise
                    self.skipTest(f'{module} needs {missing}, which is not installed here')
            if results is None:
                continue
            (ordinary, crash), results = results[0], results[1:]
            with self.subTest(fixture=label, step='the ordinary reply'):
                self.assertIsNone(crash)
                self.assertEqual([], breakouts(ordinary))
            for (path, payload), (text, crash) in zip([(p, h) for p in paths for h in ('R1', '#430')], results):
                with self.subTest(fixture=label, field='.'.join(map(str, path)), payload=payload):
                    self.assertIsNone(crash)
                    self.assertEqual([], breakouts(text, ordinary))


class BreakoutTests(unittest.TestCase):
    """The check itself: it must see each way out."""

    def test_each_way_out_is_seen(self):
        self.assertEqual([], breakouts('| a | `b` |\n| **Tag** | `ZQ5 >forged #h1 ZQ6` |'))
        self.assertIn('adds a line', breakouts('| a | `b ZQ1@all\nZQ4` |'))
        self.assertIn('opens or closes a code block', breakouts('| `ZQ5\n```', ordinary='| a |'))
        self.assertIn('opens or closes a code block', breakouts('x\n```\nZQ5\n```\n>forged\n```', ordinary='x\n```\nb\n```'))
        self.assertIn("starts a line with '>forged'", breakouts('x\n```\nZQ5\n```\n>forged\n```'))
        self.assertEqual([], breakouts('x\n```\nZQ5 `\n>forged\n#h1\n```', ordinary='x\n```\nb\n```'))
        self.assertIn("starts a line with '>forged'", breakouts('| `ZQ5 ```\n>forged'))
        self.assertIn("starts a line with '#h1'", breakouts('| `ZQ5 ``` >forged\n#h1'))
        self.assertIn("starts a line with '` zq6'", breakouts('| `ZQ5 ``` >forged #h1\n` ZQ6` |'))
        self.assertIn('ends a code span (an odd number of backticks on a line)', breakouts('| `a`b` |'))
        self.assertIn('posts a mention outside a code span', breakouts('| `a` @all |'))
        # A card's code span opens with more backticks than the value holds; a fence holds no other backtick.
        self.assertEqual([], breakouts('- **Owner**: ``ZQ1` x`` · **B**: `c`'))
        self.assertEqual([], breakouts('````ZQ5 ``` >forged #h1 ` ZQ6````', ordinary='a'))


if __name__ == '__main__':
    unittest.main()
