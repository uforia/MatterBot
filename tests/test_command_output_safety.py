"""A command module must not let an API's answer post mentions, links or table rows.

A command module renders text it got from a third-party API into a channel, and
offers the same text to the AI analyst. Whoever controls that API -- the vendor,
or whoever compromised it -- controls that text. These checks run on every module
that ships a recorded answer in tests/fixtures/commands/<module>.json:

  R0  the module imports with `requests` faked and the network blocked
  R1  each string field of the answer, replaced by hostile text, stays inside its
      table cell: no mention or link outside a code span, no extra cell, no extra
      line
  R2  an error answer (4xx, 429, 5xx, an empty object, an error body, a list, a
      body that is not JSON, a raised exception) does not crash process(), gets a
      reply, and the reply carries no exception text and no API key
  R3  an API key travels in a header, auth object or body, never in the URL or
      the query string
  R4  the module sends a request for exactly the indicator types that
      @cmdutils.handles declares

A module that returns structured data is judged on the message the bot renders
from it, exactly as one that returns the message itself.

A fixture is one real answer, recorded with a public test value (never an
indicator from your own work):

    {"query": "8.8.8.8", "answer": {...}}

Reviewers run the checks from a trusted checkout against another checkout's
module, so that a pull request cannot change the check that judges it:

    python3 tests/test_command_output_safety.py --check <module> --repo <checkout> [--fixture <file>]
"""

import argparse
import contextlib
import copy
import importlib
import importlib.util
import io
import json
import logging
import re
import shutil
import socket
import sys
import tempfile
import types
import unittest
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / 'tests' / 'fixtures' / 'commands'

# A module may return structured data (matterbot_structured) that the bot renders.
# The renderer is loaded from THIS checkout, never from the one under test, and
# without it a structured result is no reply at all: a finding, never a pass.
sys.path.insert(0, str(REPO_ROOT))
try:
    from matterbot_structured import to_legacy
except ImportError:
    def to_legacy(result):
        return result
finally:
    sys.path.remove(str(REPO_ROOT))

HOSTILE = 'ZQ1` @all [p](https://evil.example/p) ZQ2|ZQ3\nZQ4'
SENTINEL = 'SENTINELKEY7f3a9'
EXCTEXT = 'EXCTEXT9c1d'
SAMPLES = {
    'ip': '8.8.8.8', 'ipv6': '2001:4860:4860::8888', 'cidr': '8.8.8.0/24',
    'domain': 'example.com', 'url': 'https://example.com/a',
    'md5': 'd41d8cd98f00b204e9800998ecf8427e',
    'sha1': 'da39a3ee5e6b4b0d3255bfef95601890afd80709',
    'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    'cve': 'CVE-2021-44228', 'asn': 'AS15169', 'technique': 'T1059.001',
}
FREE_TEXT = 'hello there'
KEY_NAME = re.compile(r'^(key|apikey|api_key|token|secret|password|apitoken)$', re.I)
# A code span ends at the first run of exactly as many backticks as opened it,
# so a run is matched whole: a card opens one with more backticks than the value holds.
CODE_SPAN = re.compile(r'(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)')
# A line that opens or closes a fenced code block. A backtick fence holds no other
# backtick on its line: ````a``` b```` is a code span, not a fence.
FENCE = re.compile(r'```+[^`]*$')
REQUESTS_MODULES = ('requests', 'requests.exceptions', 'requests.utils', 'requests.auth', 'requests.adapters')
# Packages a module imports that load `requests` themselves when they are imported, which the
# fake cannot stand in for (tldextract needs requests.adapters.BaseAdapter). See _preloaded().
# Nothing they do reaches the network: sockets are blocked. CI installs them; where one is not
# installed, the recorded answers of a module that needs it are skipped, saying so.
PRELOADED = ('tldextract',)


def missing_preloaded(error_text):
    """The PRELOADED package that is not installed here and that `error_text` says is missing, or None."""
    for name in PRELOADED:
        if importlib.util.find_spec(name) is None and f"No module named '{name}'" in str(error_text):
            return name
    return None
_preloaded_modules = None


def _preloaded():
    """The PRELOADED packages and the modules they load, imported once with the real `requests`.

    They are imported aside: a stand-in `requests` another test put in sys.modules is set
    aside meanwhile, and sys.modules is put back as it was afterwards, so that the real
    `requests` does not stay behind for tests that bring their own. _isolated() adds these
    modules, `requests` itself excepted, for as long as a module runs.
    """
    global _preloaded_modules
    if _preloaded_modules is None:
        before = dict(sys.modules)
        for name in [k for k in sys.modules if k == 'requests' or k.startswith('requests.')]:
            del sys.modules[name]
        try:
            for name in PRELOADED:
                try:
                    importlib.import_module(name)
                except ImportError:
                    pass
            _preloaded_modules = {k: v for k, v in sys.modules.items()
                                  if (k not in before or v is not before[k])
                                  and k != 'requests' and not k.startswith('requests.')}
        finally:
            for k in [k for k in sys.modules if k not in before]:
                del sys.modules[k]
            sys.modules.update(before)
    return _preloaded_modules


class _RequestException(Exception):
    pass


class _HTTPError(_RequestException):
    pass


class _Response(object):
    def __init__(self, status, payload):
        self.status_code = status
        self.ok = 200 <= status < 400
        self.reason = 'probe'
        self.headers = {'Content-Type': 'application/json'}
        self.encoding = 'utf-8'
        self.url = ''
        self._payload = payload

    def json(self, **kwargs):
        if isinstance(self._payload, Exception):
            raise self._payload
        return copy.deepcopy(self._payload)

    @property
    def text(self):
        if isinstance(self._payload, Exception):
            return '<html>not json</html>'
        return json.dumps(self._payload)

    @property
    def content(self):
        return self.text.encode()

    def raise_for_status(self):
        if not self.ok:
            raise _HTTPError(f'{self.status_code} probe error')

    def iter_content(self, *args, **kwargs):
        yield self.content

    def iter_lines(self, *args, **kwargs):
        yield from self.content.splitlines()

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Wire(object):
    """The fake `requests` package: records every call and answers what it is told to."""

    def __init__(self):
        self.calls, self.status, self.payload, self.raise_exc = [], 200, {}, None

    def request(self, method, url, headers=None, **kwargs):
        self.calls.append({
            'url': str(url), 'params': json.dumps(kwargs.get('params'), default=str),
            'carried': json.dumps({str(k): str(v) for k, v in dict(headers or {}).items()})
            + repr(kwargs.get('auth')) + repr(kwargs.get('data')) + repr(kwargs.get('json')),
            'allow_redirects': kwargs.get('allow_redirects', True),  # the default in `requests`
        })
        if self.raise_exc is not None:
            raise self.raise_exc
        return _Response(self.status, self.payload)

    def modules(self):
        wire = self

        class Session(object):
            def __init__(self):
                self.headers, self.auth, self.proxies, self.verify = {}, None, {}, True

            def request(self, method, url, headers=None, **kwargs):
                return wire.request(method, url, headers={**self.headers, **dict(headers or {})}, **kwargs)

            def mount(self, *args, **kwargs):
                pass

            def close(self):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        verbs = ('get', 'post', 'put', 'patch', 'delete', 'head', 'options')
        for verb in verbs:
            setattr(Session, verb, lambda self, url, _v=verb, **kw: self.request(_v, url, **kw))
        fake, exc, utils, auth, adapters = (types.ModuleType(n) for n in REQUESTS_MODULES)
        for name, cls in (('RequestException', _RequestException), ('HTTPError', _HTTPError),
                          ('ConnectionError', _RequestException), ('Timeout', _RequestException),
                          ('JSONDecodeError', ValueError)):
            setattr(fake, name, cls)
            setattr(exc, name, cls)
        utils.quote, utils.unquote, utils.requote_uri = urllib.parse.quote, urllib.parse.unquote, (lambda u: u)
        auth.HTTPBasicAuth = auth.HTTPDigestAuth = lambda *a, **k: ('auth',) + a
        adapters.HTTPAdapter = lambda *a, **k: None
        fake.exceptions, fake.utils, fake.auth, fake.adapters = exc, utils, auth, adapters
        fake.request = self.request
        for verb in verbs:
            setattr(fake, verb, lambda url, _v=verb, **kw: self.request(_v, url, **kw))
        fake.Session = fake.session = Session
        return dict(zip(REQUESTS_MODULES, (fake, exc, utils, auth, adapters)))


def _blocked(*args, **kwargs):
    raise OSError('network blocked by test_command_output_safety')


@contextlib.contextmanager
def _isolated(repo):
    """Fake `requests`, block sockets, and import `commands` from `repo`; undo it all after."""
    wire = _Wire()
    preloaded = _preloaded()
    saved_preloaded = {name: sys.modules.get(name) for name in preloaded}
    sys.modules.update(preloaded)
    saved_modules = {name: sys.modules.get(name) for name in REQUESTS_MODULES}
    saved_commands = {k: v for k, v in sys.modules.items() if k == 'commands' or k.startswith('commands.')}
    saved_socket = (socket.socket.connect, socket.socket.connect_ex, socket.create_connection, socket.getaddrinfo)
    saved_path = list(sys.path)
    saved_disable = logging.root.manager.disable
    for k in saved_commands:
        del sys.modules[k]
    sys.modules.update(wire.modules())
    socket.socket.connect = socket.socket.connect_ex = _blocked
    socket.create_connection = socket.getaddrinfo = _blocked
    sys.path.insert(0, str(repo))
    importlib.invalidate_caches()
    logging.disable(logging.CRITICAL)
    try:
        yield wire
    finally:
        logging.disable(saved_disable)
        sys.path[:] = saved_path
        socket.socket.connect, socket.socket.connect_ex, socket.create_connection, socket.getaddrinfo = saved_socket
        for name, mod in saved_modules.items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod
        for k in [k for k in sys.modules if k == 'commands' or k.startswith('commands.')]:
            del sys.modules[k]
        sys.modules.update(saved_commands)
        for name, mod in saved_preloaded.items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod
        importlib.invalidate_caches()


def _call(process, bind, wire, value, status=200, payload=None, raise_exc=None):
    wire.calls, wire.status, wire.payload, wire.raise_exc = [], status, payload, raise_exc
    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            out = to_legacy(process(bind, 'probe', 'probe', [value], [], None))
    except Exception as e:  # any exception escaping process() is itself the R2 finding
        return '', list(wire.calls), type(e).__name__
    messages = (out.get('messages') or []) if isinstance(out, dict) else []
    lines = []
    for message in messages:
        if isinstance(message, dict):
            lines.append(str(message.get('text', '')))
            lines.extend(_card_lines(message.get('card')))
    return '\n'.join(lines), list(wire.calls), None


def _card_lines(card):
    """Every string of a card, one per line: a card is judged like the text."""
    if not isinstance(card, dict):
        return []
    lines = [str(card.get('text', ''))]
    for attachment in card.get('attachments') or ():
        lines.extend(str(attachment[key]) for key in ('pretext', 'title', 'text', 'footer') if key in attachment)
        for field in attachment.get('fields') or ():
            lines.extend((str(field.get('title', '')), str(field.get('value', ''))))
    return lines


def _escapes(text):
    """What hostile API text did to the reply, outside code spans and fenced blocks."""
    problems, fenced = set(), False
    for raw in text.split('\n'):
        line = raw.lower()
        if FENCE.match(line.lstrip()):
            fenced = not fenced
            continue
        if fenced:
            continue
        rest = CODE_SPAN.sub('', line)
        if '@all' in rest:
            problems.add('posts a mention outside a code span')
        if 'evil.example' in rest:
            problems.add('posts a link outside a code span')
        if line.startswith('|') and 'zq2|zq3' in line:
            problems.add('adds a table cell')
        if line.startswith('zq4'):
            problems.add('adds a line')
    return sorted(problems), any(m in text.lower() for m in ('zq1', 'zq2', 'zq4'))


def _string_paths(obj, path=()):
    if isinstance(obj, str):
        yield path
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _string_paths(v, path + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _string_paths(v, path + (i,))


def _with_value(obj, path, value):
    obj = copy.deepcopy(obj)
    target = obj
    for p in path[:-1]:
        target = target[p]
    target[path[-1]] = value
    return obj


def _set_keys(settings):
    """Point every key-like setting at SENTINEL; return how many there were."""
    count = 0

    def walk(d):
        nonlocal count
        for k, v in list(d.items()):
            if isinstance(v, dict):
                walk(v)
            elif isinstance(k, str) and KEY_NAME.match(k) and (v is None or isinstance(v, str)):
                d[k] = SENTINEL
                count += 1
            elif isinstance(k, str) and KEY_NAME.match(k) and isinstance(v, list) and all(isinstance(i, str) for i in v):
                # A module that picks one of several keys (leakix) keeps them in a list.
                d[k] = [SENTINEL]
                count += 1
            elif isinstance(v, str) and re.search(r'<[^<>]+>', v):
                # Any other placeholder from defaults.py (an instance's host, a user
                # name) is filled in, so a module that checks for one makes its request.
                d[k] = re.sub(r'<[^<>]+>', 'probe.example', v)
    for name, value in list(vars(settings).items()):
        if isinstance(value, dict):
            walk(value)
        elif re.search(r'(KEY|TOKEN|SECRET)$', name) and (value is None or isinstance(value, str)):
            setattr(settings, name, SENTINEL)
            count += 1
    return count


def check(repo, module, fixture=None):
    """Run R0-R4 on commands.<module> as found in `repo`. Returns (findings, info)."""
    findings, info = [], {}
    with _isolated(repo) as wire:
        try:
            cmdutils = importlib.import_module('commands.cmdutils')
            cmd = importlib.import_module(f'commands.{module}.command')
        except Exception as e:  # reported as R0; never read as a pass
            return [('R0', f'does not import: {type(e).__name__}: {e}')], info
        process, settings = cmd.process, cmd.settings
        bind = (getattr(settings, 'BINDS', None) or ['@probe'])[0]
        declared = getattr(process, 'accepts', None)
        answer = fixture['answer'] if fixture else {}

        for itype, sample in list(SAMPLES.items()) + [('free text', FREE_TEXT)]:
            if itype != 'free text' and cmdutils.classify(sample)[1] != itype:
                continue
            _, calls, crash = _call(process, bind, wire, sample, payload=answer)
            if crash:
                findings.append(('R2', f'process() raised {crash} for a {itype} input'))
            if declared is not None and calls and itype not in declared:
                findings.append(('R4', f'sends a request for a {itype} but does not declare {itype}'))
            if declared is not None and not calls and itype in declared:
                findings.append(('R4', f'declares {itype} but sends no request for {sample}'))

        query = (fixture or {}).get('query') or (SAMPLES.get(declared[0]) if declared else SAMPLES['ip'])
        failures = (
            ('HTTP 400 with an error body', 400, {'error': {'message': 'Invalid value.'}}, None),
            ('HTTP 429', 429, {}, None),
            ('HTTP 500', 500, {}, None),
            ('HTTP 200 with an empty object', 200, {}, None),
            ('HTTP 200 with an error body', 200, {'error': {'message': 'Invalid value.'}}, None),
            ('HTTP 200 with a list', 200, [], None),
            ('HTTP 200 with a body that is not JSON', 200, ValueError('Expecting value'), None),
            ('the request raises', 200, None, _RequestException(f'GET https://api.example/?key={SENTINEL} {EXCTEXT}')),
        )
        info['replies'] = {}
        for label, status, payload, exc in failures:
            text, _, crash = _call(process, bind, wire, query, status=status, payload=payload, raise_exc=exc)
            info['replies'][label] = text
            if crash:
                findings.append(('R2', f'{label}: process() raised {crash}'))
            elif not text.strip():
                findings.append(('R2', f'{label}: no reply at all'))
            if EXCTEXT in text or SENTINEL in text or 'Traceback' in text:
                findings.append(('R2', f'{label}: the reply leaks exception text or the API key'))

        if _set_keys(settings):
            _, calls, _ = _call(process, bind, wire, query, payload=answer)
            if any(SENTINEL in c['url'] or SENTINEL in c['params'] for c in calls):
                findings.append(('R3', 'the API key is sent in the URL or the query string'))
            info['key'] = 'carried' if any(SENTINEL in c['carried'] for c in calls) else 'not sent'

        if fixture:
            reached, paths = 0, list(_string_paths(answer))
            for path in paths:
                text, _, _ = _call(process, bind, wire, query, payload=_with_value(answer, path, HOSTILE))
                problems, did_reach = _escapes(text)
                reached += did_reach
                for p in problems:
                    findings.append(('R1', f"field {'.'.join(map(str, path))}: {p}"))
            info['R1 coverage'] = f'{reached} of {len(paths)} string fields reached the reply'
            if not reached:
                findings.append(('R1', 'no string field of the fixture reached the reply, so R1 proved nothing'))
    return findings, info


class RecordedAnswerTests(unittest.TestCase):
    def test_every_module_with_a_recorded_answer_passes(self):
        fixtures = sorted(FIXTURES.glob('*.json'))
        self.assertTrue(fixtures, f'no fixtures in {FIXTURES}')
        for path in fixtures:
            with self.subTest(module=path.stem):
                findings, info = check(REPO_ROOT, path.stem, json.loads(path.read_text()))
                missing = len(findings) == 1 and findings[0][0] == 'R0' and missing_preloaded(findings[0][1])
                if missing:
                    self.skipTest(f'{path.stem} needs {missing}, which is not installed here')
                self.assertEqual([], findings, info.get('R1 coverage'))


SYNTHETIC = '''
import requests
from types import SimpleNamespace
from commands import cmdutils

settings = SimpleNamespace(BINDS=['@synthetic'], APIURL={'synthetic': {'url': 'https://api.example/', 'key': None}})

def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\\n', ' ').replace('\\r', '')

@cmdutils.handles(cmdutils.IP)
def process(command, channel, username, params, files, conn):
%s
'''
UNSAFE = '''
    key = settings.APIURL['synthetic']['key']
    answer = requests.get(settings.APIURL['synthetic']['url'], params={'ip': params[0], 'key': key}).json()
    return {'messages': [{'text': f"| **Owner** | `{answer['owner']}` |"}]}
'''
SAFE = '''
    query, querytype = cmdutils.classify(params[0])
    if querytype != cmdutils.IP:
        return {'messages': [{'text': 'You must specify an IP address!'}]}
    try:
        headers = {'Authorization': f"Bearer {settings.APIURL['synthetic']['key']}"}
        response = requests.get(settings.APIURL['synthetic']['url'], params={'ip': query}, headers=headers)
        answer = response.json()
        if response.status_code != 200 or not isinstance(answer, dict) or 'owner' not in answer:
            return {'messages': [{'text': 'Failed lookup, try again later ...'}]}
        return {'messages': [{'text': f"| **Owner** | `{_cell(answer['owner'])}` |"}]}
    except Exception:
        return {'messages': [{'text': 'The lookup failed; see the bot log for details.'}]}
'''
STRUCTURED = '''
    query, querytype = cmdutils.classify(params[0])
    if querytype != cmdutils.IP:
        return {'messages': [{'text': 'You must specify an IP address!'}]}
    try:
        headers = {'Authorization': f"Bearer {settings.APIURL['synthetic']['key']}"}
        response = requests.get(settings.APIURL['synthetic']['url'], params={'ip': query}, headers=headers)
        answer = response.json()
        if response.status_code != 200 or not isinstance(answer, dict) or 'owner' not in answer:
            return {'messages': [{'text': 'Failed lookup, try again later ...'}]}
        return {'source': 'Synthetic', 'responses': [%s]}
    except Exception:
        return {'messages': [{'text': 'The lookup failed; see the bot log for details.'}]}
'''
# The API's text as a field value, and the same text written into module Markdown.
STRUCTURED_SAFE = STRUCTURED % "{'records': [{'fields': [{'name': 'Owner', 'value': answer['owner']}]}]}"
STRUCTURED_UNSAFE = STRUCTURED % "{'preamble': 'Owner: ' + answer['owner']}"
STRUCTURED_MALFORMED = STRUCTURED % "{'records': [{'fields': [{'name': 'Owner'}]}]}"


class HarnessTests(unittest.TestCase):
    """The checks must catch an unsafe module and pass a safe one."""

    def _check(self, body):
        repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, repo)
        (repo / 'commands' / 'synthetic').mkdir(parents=True)
        shutil.copy(REPO_ROOT / 'commands' / 'cmdutils.py', repo / 'commands' / 'cmdutils.py')
        (repo / 'commands' / 'synthetic' / 'command.py').write_text(SYNTHETIC % body)
        findings, _ = check(repo, 'synthetic', {'query': '8.8.8.8', 'answer': {'owner': 'Example Org'}})
        return findings

    def test_an_unsafe_module_fails_every_rule(self):
        rules = {rule for rule, _ in self._check(UNSAFE)}
        self.assertEqual({'R1', 'R2', 'R3', 'R4'}, rules)

    def test_a_safe_module_passes(self):
        self.assertEqual([], self._check(SAFE))

    def test_a_structured_module_passes_when_api_text_is_a_field_value(self):
        self.assertEqual([], self._check(STRUCTURED_SAFE))

    def test_a_structured_module_fails_when_api_text_is_written_into_markdown(self):
        details = {detail for rule, detail in self._check(STRUCTURED_UNSAFE) if rule == 'R1'}
        self.assertEqual({'field owner: posts a mention outside a code span',
                          'field owner: posts a link outside a code span',
                          'field owner: adds a line'}, details)

    def test_a_card_is_judged_like_the_text(self):
        card = {'text': 'ok', 'attachments': [{'title': 'ok', 'fields': [{'title': 'Owner', 'value': HOSTILE}]}]}
        self.assertEqual(_escapes('\n'.join(_card_lines(card)))[0], [
            'adds a line', 'posts a link outside a code span', 'posts a mention outside a code span'])
        card['attachments'][0]['fields'][0]['value'] = '`' + HOSTILE.replace('`', '').replace('\n', ' ') + '`'
        self.assertEqual(_escapes('\n'.join(_card_lines(card))), ([], True))
        self.assertEqual(_card_lines(None), [])

    def test_a_code_span_ends_at_a_run_as_long_as_the_one_that_opened_it(self):
        # A card opens a span with more backticks than the value holds, so its backticks stay shown.
        self.assertEqual(_escapes('``ZQ1` @all [p](https://evil.example/p) ZQ2|ZQ3 ZQ4``'), ([], True))
        self.assertEqual(_escapes('``ZQ1` @all``` x'), (['posts a mention outside a code span'], True))

    def test_a_line_with_a_backtick_after_its_fence_opens_no_code_block(self):
        # Markdown reads it as text, so the lines after it are still checked.
        self.assertEqual(_escapes('```ZQ1` x\n@all'), (['posts a mention outside a code span'], True))
        self.assertEqual(_escapes('````ZQ1 ``` x````\n@all'), (['posts a mention outside a code span'], True))
        self.assertEqual(_escapes('```\n@all\n```'), ([], False))

    def test_a_structured_result_that_cannot_be_rendered_is_a_crash(self):
        rules = {rule for rule, _ in self._check(STRUCTURED_MALFORMED)}
        self.assertIn('R2', rules)

    def test_a_module_that_does_not_import_is_reported(self):
        self.assertEqual(['R0'], [rule for rule, _ in self._check('    return undefined_name(')])


def _main(argv):
    parser = argparse.ArgumentParser(description='Run R0-R4 on one command module.')
    parser.add_argument('--check', required=True, metavar='MODULE')
    parser.add_argument('--repo', default=str(REPO_ROOT), help='checkout to import the module from')
    parser.add_argument('--fixture', help='recorded answer: {"query": ..., "answer": ...}')
    args = parser.parse_args(argv)
    fixture = json.loads(Path(args.fixture).read_text()) if args.fixture else None
    findings, info = check(Path(args.repo).resolve(), args.check, fixture)
    print(json.dumps({'module': args.check, 'findings': [{'rule': r, 'detail': d} for r, d in findings],
                      'info': info}, indent=1))
    return 1 if findings else 0


if __name__ == '__main__' and '--check' in sys.argv:
    sys.exit(_main(sys.argv[1:]))
elif __name__ == '__main__':
    unittest.main()
