"""Every HTTP request a command module or a feed module makes has a timeout.

A command runs on one of a fixed number of worker threads. `requests` waits
forever by default, so one API that stops answering holds its thread until the
bot is restarted, and enough of them stop every command.

A feed module is stopped by the feed runner after `Modules.timeout` seconds, but
that discards the whole run: one page that never answers costs every item the
module had already collected, on every pass.
"""

import ast
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VERBS = {'get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'request'}


def _sessions(tree):
    """Names bound to requests.Session() / requests.session(), by `=` or `with ... as`."""
    def is_session(node):
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ('Session', 'session') and ast.unparse(node.func.value) == 'requests')
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and is_session(node.value):
            names.update(ast.unparse(target) for target in node.targets)
        elif isinstance(node, ast.With):
            names.update(ast.unparse(item.optional_vars) for item in node.items
                         if item.optional_vars is not None and is_session(item.context_expr))
    return names


def requests_without_timeout(source):
    """[(line, call)] for each requests / session call in `source` that sets no timeout."""
    tree = ast.parse(source)
    callers = {'requests'} | _sessions(tree)
    found = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in VERBS):
            continue
        caller = ast.unparse(node.func.value)
        if caller not in callers:
            continue
        if any(keyword.arg in ('timeout', None) for keyword in node.keywords):
            continue    # timeout=..., or **kwargs that may carry it
        found.append((node.lineno, f'{caller}.{node.func.attr}'))
    return sorted(found)


class ScanTests(unittest.TestCase):
    def test_a_call_without_a_timeout_is_found(self):
        source = ("import requests\n"
                  "requests.get(url)\n"
                  "session = requests.Session()\n"
                  "session.post(url, json={})\n"
                  "with requests.Session() as s:\n"
                  "    s.get(url)\n")
        self.assertEqual(requests_without_timeout(source),
                         [(2, 'requests.get'), (4, 'session.post'), (6, 's.get')])

    def test_a_call_with_a_timeout_and_a_dict_lookup_are_not(self):
        source = ("import requests\n"
                  "requests.get(url, timeout=(10, 30))\n"
                  "session = requests.Session()\n"
                  "session.get(url, **options)\n"
                  "s = {}\n"
                  "s.get('provider')\n")
        self.assertEqual(requests_without_timeout(source), [])


class CommandModuleTests(unittest.TestCase):
    def test_no_command_module_makes_a_request_without_a_timeout(self):
        offenders = {}
        files = sorted((REPO_ROOT / 'commands').glob('*/*.py'))
        self.assertGreater(len(files), 100)
        for path in files:
            found = requests_without_timeout(path.read_text(encoding='utf-8'))
            if found:
                offenders[str(path.relative_to(REPO_ROOT))] = found
        self.assertEqual(offenders, {}, 'add timeout=(10, 30) to these calls')


class FeedModuleTests(unittest.TestCase):
    def test_no_feed_module_makes_a_request_without_a_timeout(self):
        offenders = {}
        files = sorted((REPO_ROOT / 'modules').glob('**/*.py'))
        self.assertGreater(len(files), 200)
        for path in files:
            found = requests_without_timeout(path.read_text(encoding='utf-8'))
            if found:
                offenders[str(path.relative_to(REPO_ROOT))] = found
        self.assertEqual(offenders, {}, 'add timeout=(10, 30) to these calls')


if __name__ == '__main__':
    unittest.main()
