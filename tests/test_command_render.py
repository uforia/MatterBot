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
response's text instead of as JSON, for a module that reads plain text. With
`"routes": true` the answer maps a part of a URL to the answer for requests to it,
for a module that asks two services (a request no part matches gets `{}`).
`without` names packages the module must not find, so a reply does not depend on
whether they are installed (`attackmatrix` draws its graph only with `graphviz`).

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
"""

import importlib
import json
import sys
import tempfile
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


def fixtures():
    return [(path.stem, json.loads(path.read_text())) for path in sorted(SYNTHETIC.glob('*.json'))]


def with_value(answer, path, value):
    """The answer with the string at `path` replaced; a raw answer is that string."""
    return value if not path else safety._with_value(answer, path, value)


def replies(name, fixture, answers):
    """The module's reply to each answer: (text, the exception process() raised or None)."""
    text_property, request = safety._Response.text, safety._Wire.request
    if fixture.get('raw'):
        safety._Response.text = property(lambda response: response._payload if isinstance(response._payload, str)
                                         else text_property.fget(response))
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
        safety._Response.text, safety._Wire.request = text_property, request
        for package, module in hidden.items():
            if module is None:
                sys.modules.pop(package, None)
            else:
                sys.modules[package] = module


def _replies(name, fixture, answers):
    with safety._isolated(safety.REPO_ROOT) as wire, tempfile.TemporaryDirectory() as tmp:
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
            text, _, crash = safety._call(process, bind, wire, fixture['query'], payload=answer)
            out.append((text, crash))
        return out


def fences(text):
    return sum(1 for line in text.split('\n') if line.lstrip().startswith('```'))


def breakouts(text, ordinary=None):
    """What a hostile value did to the reply that it should not have."""
    problems, _ = safety._escapes(text)
    if ordinary is not None and fences(text) > fences(ordinary):
        problems.append('opens or closes a code block')
    fenced = False
    for line in text.split('\n'):
        if line.lstrip().startswith('```'):
            fenced = not fenced
            continue
        if fenced:
            continue
        problems.extend(f'starts a line with {start!r}' for start in LINE_STARTS
                        if line.lstrip().lower().startswith(start))
        if line.count('`') % 2:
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
            paths = list(safety._string_paths(fixture['answer']))
            answers = [with_value(fixture['answer'], path, payload)
                       for path in paths for payload in (safety.HOSTILE, MARKDOWN)]
            with self.subTest(fixture=name, step='the module answers'):
                results = None
                results = replies(name, fixture, answers)  # a module that cannot be loaded fails here, alone
            if results is None:
                continue
            reached = set()
            expected = set(fixture.get('unreached', {}))
            # A marker the ordinary reply already holds (an answer hostile in a key) tells nothing.
            marks = [mark for mark in ('zq1', 'zq2', 'zq4', 'zq5', 'zq6') if mark not in fixture['reply'].lower()]
            for (path, payload), (text, crash) in zip([(p, h) for p in paths for h in ('R1', '#430')], results):
                with self.subTest(fixture=name, field='.'.join(map(str, path)), payload=payload):
                    self.assertIsNone(crash)
                    self.assertEqual([], breakouts(text, fixture['reply']))
                    if any(mark in text.lower() for mark in marks):
                        reached.add('.'.join(map(str, path)))
            with self.subTest(fixture=name):
                self.assertEqual(sorted(expected), sorted({'.'.join(map(str, p)) for p in paths} - reached),
                                 'the fields hostile text does not reach, against those `unreached` names')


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


if __name__ == '__main__':
    unittest.main()
