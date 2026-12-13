"""unprotectit builds its cache from the project's repository and searches it."""

import importlib
import io
import json
import shutil
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

FAILED = 'Building the Unprotect.it cache failed; see the bot log for details.'
ARCHIVE = 'https://codeload.github.com/Unprotect-Project/ContributeV2/tar.gz/refs/heads/main'
# The layout of the repository, with entries cut down from real ones.
TREE = {
    'Techniques/IsDebuggerPresent/info.yaml': 'name: IsDebuggerPresent\ncategories: Anti-Debugging\ntags: isdebuggerpresent\n',
    'Techniques/IsDebuggerPresent/description.txt': 'This function checks a flag in the PEB.',
    'Techniques/IsDebuggerPresent/Snippets/C___fr0gger/info.yaml': 'language: C++\nassociated_technique: IsDebuggerPresent\n',
    'Techniques/IsDebuggerPresent/Snippets/C___fr0gger/code.txt': 'if (IsDebuggerPresent()) return 1;',
    'Techniques/IsDebuggerPresent/Snippets/C___fr0gger/description.txt': 'A check in C++.',
    'Techniques/Process Hollowing_ RunPE/info.yaml': 'name: Process Hollowing, RunPE\ncategories: Process Manipulating\n',
    'Techniques/Process Hollowing_ RunPE/description.txt': 'Injects code into a | legitimate `process`.\nSecond line.',
    'Techniques/Broken/info.yaml': 'RAISE',
    'Techniques/Broken/description.txt': 'Never listed.',
    'Rules/Detect PEB BeingDebugged Flag/info.yaml': 'name: Detect PEB BeingDebugged Flag\ntype: CAPA\n',
    'Rules/Detect PEB BeingDebugged Flag/rule.txt': 'rule:\n  meta:\n    name: check for PEB BeingDebugged flag\n',
    'README.md': 'not part of the cache',
}
OLD_CACHE = {'techniques': {'1': {'id': 1, 'key': 'peb-flag', 'unprotect_id': 'U0101', 'name': 'PEB flag',
                                  'description': 'Reads the BeingDebugged flag.', 'tags': 'antidebug'}}}


def _flat(text):
    """Stands in for PyYAML, which the test run does not have: `key: value` lines only."""
    if text == 'RAISE':
        raise ValueError('not YAML')
    return dict(line.split(': ', 1) for line in text.splitlines() if ': ' in line)


def _archive(tree):
    blob = io.BytesIO()
    with tarfile.open(fileobj=blob, mode='w:gz') as archive:
        for path, text in tree.items():
            data = text.encode()
            member = tarfile.TarInfo('ContributeV2-main/' + path)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return blob.getvalue()


class FakeResponse(object):
    def __init__(self, content, status_code=200):
        self.content, self.status_code = content, status_code

    def iter_content(self, chunk_size=None):
        yield self.content

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='upi-'))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.cache = self.dir / 'unprotectit.json'

    def _run(self, params, content=b'', status=200, cache=None):
        """Run process(). Returns (messages, URLs requested)."""
        if cache is not None:
            self.cache.write_text(json.dumps(cache))
        sent = []
        real = sys.modules.get('requests')
        fake = types.ModuleType('requests')

        def get(url, **kwargs):
            sent.append(url)
            return FakeResponse(content, status)
        fake.get = get
        sys.modules['requests'] = fake
        sys.modules.pop('commands.unprotectit.command', None)
        try:
            command = importlib.import_module('commands.unprotectit.command')
            command.settings.CACHE = str(self.cache)
            command._yaml = _flat
            # buildcache() names the default reader in its call; point that at the stand-in too.
            command.build_entries.__defaults__ = (_flat,)
            return command.process('@upi', 'soc', 'alice', list(params), [], None)['messages'], sent
        finally:
            sys.modules.pop('commands.unprotectit.command', None)
            if real is not None:
                sys.modules['requests'] = real
            else:
                del sys.modules['requests']


class BuildTests(Case):
    def test_the_first_query_builds_the_cache_from_the_archive(self):
        with self.assertLogs('MatterBot', level='WARNING'):     # the entry that cannot be read
            messages, sent = self._run(['isdebuggerpresent'], _archive(TREE))
        self.assertEqual(sent, [ARCHIVE])
        self.assertIn('| Techniques | 2 |', messages[0]['text'])
        self.assertIn('| Snippets | 1 |', messages[0]['text'])
        self.assertIn('| Detection Rules | 1 |', messages[0]['text'])
        cache = json.loads(self.cache.read_text())
        self.assertEqual(sorted(cache['techniques']), ['IsDebuggerPresent', 'Process Hollowing_ RunPE'])
        self.assertEqual(cache['techniques']['Process Hollowing_ RunPE']['key'], 'process-hollowing-runpe')
        self.assertEqual(cache['snippets']['IsDebuggerPresent/Snippets/C___fr0gger']['language'],
                         {'label': 'C++', 'code_class': 'cpp'})
        self.assertEqual(cache['detection_rules']['Detect PEB BeingDebugged Flag']['type'],
                         {'name': 'CAPA', 'syntax_lang': 'yml'})

    def test_a_source_that_is_gone_gets_the_modules_own_message(self):
        with self.assertLogs('MatterBot', level='ERROR'):
            messages, _ = self._run(['peb'], b'<html>Not Found</html>', status=404)
        self.assertEqual([m['text'] for m in messages], [FAILED])
        self.assertFalse(self.cache.exists())

    def test_a_download_that_is_no_archive_or_holds_no_technique(self):
        for content in (b'not an archive', _archive({'README.md': 'x'})):
            with self.subTest(content=content[:14]), self.assertLogs('MatterBot', level='ERROR'):
                self.assertEqual([m['text'] for m in self._run(['peb'], content)[0]], [FAILED])
                self.assertFalse(self.cache.exists())

    def test_a_failed_rebuild_keeps_the_cache_from_before(self):
        with self.assertLogs('MatterBot', level='ERROR'):
            messages, _ = self._run(['rebuildcache'], b'', status=500, cache=OLD_CACHE)
        self.assertEqual([m['text'] for m in messages], [FAILED])
        self.assertEqual(json.loads(self.cache.read_text()), OLD_CACHE)

    def test_a_rebuild_alone_searches_for_nothing(self):
        with self.assertLogs('MatterBot', level='WARNING'):
            messages, _ = self._run(['rebuildcache'], _archive(TREE), cache=OLD_CACHE)
        self.assertEqual(len(messages), 1)
        self.assertIn('**Unprotect.it Cache Rebuilt**', messages[0]['text'])


class SearchTests(Case):
    def _cache(self):
        with self.assertLogs('MatterBot', level='WARNING'):
            self._run(['rebuildcache'], _archive(TREE))
        return json.loads(self.cache.read_text())

    def test_a_technique_is_listed_once_with_its_link(self):
        messages, sent = self._run(['isdebuggerpresent'], cache=self._cache())
        self.assertEqual(sent, [])          # answered from the cache
        text = messages[0]['text']
        self.assertEqual(text.count('| [IsDebuggerPresent](https://unprotect.it/technique/isdebuggerpresent/) |'), 1)
        self.assertIn('| This function checks a flag in the PEB. |', text)

    def test_every_word_has_to_match(self):
        cache = self._cache()
        self.assertIn('Process Hollowing, RunPE', self._run(['hollowing', 'legitimate'], cache=cache)[0][0]['text'])
        self.assertEqual(self._run(['hollowing', 'isdebuggerpresent'], cache=cache)[0], [])

    def test_a_description_cannot_break_the_table(self):
        row = next(line for line in self._run(['hollowing'], cache=self._cache())[0][0]['text'].split('\n')
                   if 'Process Hollowing' in line)
        self.assertEqual(row, '| [Process Hollowing, RunPE](https://unprotect.it/technique/process-hollowing-runpe/) '
                              '| Injects code into a legitimate process . Second line. |')

    def test_rules_and_snippets_come_as_files(self):
        messages, _ = self._run(['isdebuggerpresent'], cache=self._cache())
        self.assertEqual([(u['filename'], u['bytes']) for u in messages[1]['uploads']],
                         [('unprotectit-snippet-isdebuggerpresent-c___fr0gger.cpp', b'if (IsDebuggerPresent()) return 1;')])
        messages, _ = self._run(['beingdebugged'], cache=self._cache())
        self.assertEqual([u['filename'] for u in messages[0]['uploads']],
                         ['unprotectit-detect_peb_beingdebugged_flag-capa.yml'])

    def test_a_cache_built_from_the_old_api_keeps_answering(self):
        messages, sent = self._run(['peb'], status=404, cache=OLD_CACHE)
        self.assertEqual(sent, [])
        self.assertIn('| [U0101](https://unprotect.it/technique/peb-flag/) | Reads the BeingDebugged flag. |',
                      messages[0]['text'])


class SlugTests(unittest.TestCase):
    def test_names_as_the_site_spells_them_in_an_address(self):
        real = sys.modules.get('requests')
        sys.modules['requests'] = types.ModuleType('requests')
        sys.modules.pop('commands.unprotectit.command', None)
        try:
            command = importlib.import_module('commands.unprotectit.command')
        finally:
            sys.modules.pop('commands.unprotectit.command', None)
            if real is not None:
                sys.modules['requests'] = real
            else:
                del sys.modules['requests']
        # Each of these addresses answered 200 on unprotect.it on 2026-12-13.
        for name, slug in (('CloseHandle, NtClose', 'closehandle-ntclose'), ('C2 via FTP(S)', 'c2-via-ftps'),
                           ('.Net Reactor', 'net-reactor'), ("Hell's Gate", 'hells-gate'),
                           ('Process Doppelgänging', 'process-doppelganging'), ('SIDT, Red Pill', 'sidt-red-pill')):
            self.assertEqual(command._slug(name), slug)


if __name__ == '__main__':
    unittest.main()
