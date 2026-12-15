"""bootloaders shows the bootloaders.io entries for a hash or a file name as cards, each entry once."""

import importlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

A, B, C = 'a' * 64, 'b' * 64, 'c' * 40


def _entry(id, sha256, filename='bootmgfw.efi', **extra):
    """An entry as bootloaders.io writes them (2026-12-15), with made-up hashes."""
    entry = {'Id': id, 'Category': 'Revoked Bootloaders', 'CVE': ['Black Lotus Microsoft Windows 8.1'],
             'Commands': {'Command': 'bcdedit /copy "{current}" /d "TheBoots"', 'Description': 'Revoked May-23',
                          'Usecase': 'Persistence'},
             'Created': '2023-05-22', 'MitreID': 'T1542', 'Verified': 'TRUE', 'Tags': [filename],
             'Detection': [{'type': '', 'value': ''}],
             'Resources': ['https://uefi.org/revocationlistfile'],
             'KnownVulnerableSamples': [{'Filename': filename, 'MD5': '', 'SHA1': C if id == 'one' else '',
                                         'SHA256': sha256, 'OriginalFilename': '', 'InternalName': '',
                                         'Authentihash': {'MD5': '', 'SHA1': '', 'SHA256': 'd' * 64}}]}
    entry.update(extra)
    return entry


ENTRIES = [_entry('one', A, Detection=[{'type': 'yara_signature', 'value': 'https://example.com/rules/boot.yar'},
                                       {'type': 'sigma`](x)', 'value': 'https://example.com/rules/boot.yml'},
                                       {'type': 'sysmon_hash_block', 'value': 'not a link'}]),
           _entry('two', B, filename='grubx64.efi'),
           _entry('three', A, filename='grubx64.efi')]


class _Answer:
    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def _run(query, entries=ENTRIES, download=None, status=200, settings=None):
    """process() with the cache holding `entries` (None: no cache): (the result, its text, the URLs asked, the cache)."""
    with harness._isolated(REPO_ROOT), tempfile.TemporaryDirectory() as tmp:
        command = importlib.import_module('commands.bootloaders.command')
        cache = Path(tmp) / 'bootloaders.json'
        if entries is not None:
            cache.write_text(json.dumps(entries))
        command.settings.CACHE = str(cache)
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)
        asked = []

        def get(url, **kwargs):
            asked.append(url)
            return _Answer(status, download)

        command.requests.get = get
        result = command.process('@bl', 'soc', 'alice', [query], [], None)
        text = '\n'.join(m['text'] for m in to_legacy(result)['messages'])
        return result, text, asked, (json.loads(cache.read_text()) if cache.is_file() else None)


def _rows(text):
    return [line for line in text.split('\n') if line.startswith('| **') or line.startswith('| ***')]


class LookupTests(unittest.TestCase):
    def test_the_card(self):
        result, text, asked, _ = _run('BBBB' + 'b' * 60)
        self.assertEqual(asked, [])  # the cache answers; nothing is fetched
        self.assertTrue(text.startswith(f'**Bootloaders**\n\nBootloaders entry for `{"BBBB" + "b" * 60}` (SHA256):'))
        self.assertEqual(_rows(text), [
            '| **Category** | `Revoked Bootloaders` |',
            '| **CVE** | `Black Lotus Microsoft Windows 8.1` |',
            '| **Use Case** | `Persistence` |',
            '| **Command** | `bcdedit /copy "{current}" /d "TheBoots"` |',
            '| **Description** | `Revoked May-23` |',
            '| **MITRE ATT&CK** | `T1542` |',
            '| **Created** | `2023-05-22` |',
            '| **Verified** | `Yes` |',
            '| ***Samples*** |  |',
            '| **File Names** | `grubx64.efi` |',
            f'| **SHA256** | `{B}` |',
            f'| **Authentihash** | `{"d" * 64}` |',
            '| ***Links*** |  |',
            '| **Resources** | [uefi.org](https://uefi.org/revocationlistfile) |',
        ])

    def test_every_entry_with_the_hash_is_shown(self):
        # The loop's hash type was overwritten by the first match's detections: one entry at most was shown.
        result, text, _, _ = _run(A)
        self.assertEqual(len(result['responses']), 2)
        self.assertIn(f'Bootloaders entry for `{A}` (SHA256, entry 1 of 2):', text)
        self.assertIn(f'Bootloaders entry for `{A}` (SHA256, entry 2 of 2):', text)

    def test_each_kind_of_hash_and_file_name(self):
        for query, entries in ((C, 1), ('d' * 64, 3), ('GRUBX64.EFI', 2), ('bootmgfw.efi', 1)):
            with self.subTest(query=query):
                self.assertEqual(len(_run(query)[0]['responses']), entries)

    def test_a_tag_is_a_file_name(self):
        # Tags is a list, and the name was compared to the list itself.
        entries = [_entry('one', A, filename='', Tags=['shim.efi'])]
        self.assertEqual(len(_run('shim.efi', entries)[0]['responses']), 1)

    def test_entries_past_the_limit_are_counted(self):
        result, text, _, _ = _run('d' * 64, settings={'MAX_ENTRIES': 2})
        self.assertEqual(len(result['responses']), 2)
        self.assertTrue(text.endswith('_…and 1 more entries, not shown._'))

    def test_detection_rules_are_links_not_downloads(self):
        # Each rule was downloaded, then attached as a file holding b'xxxx'.
        result, text, asked, _ = _run(C)
        self.assertEqual(asked, [])
        self.assertNotIn('uploads', result)
        # The second rule's type keeps its letters only; the third, not a web address, is left out.
        self.assertIn('| **Detection** | [Yara Signature](https://example.com/rules/boot.yar), '
                      '[Sigmax](https://example.com/rules/boot.yml) |', text)
        self.assertNotIn('not a link', text)

    def test_a_file_name_is_shown_without_what_would_break_its_code_span(self):
        entries = [_entry('one', A, filename='a`b.efi')]
        self.assertIn('Bootloaders entry for `ab.efi` (File):', _run('a`b.efi', entries)[1])

    def test_no_entry_no_reply(self):
        # As before: `@ioc` asks this module about every indicator.
        for query in ('192.0.2.1', 'example.com', 'e' * 64):
            with self.subTest(query=query):
                self.assertEqual(_run(query)[0], {'messages': []})


class CacheTests(unittest.TestCase):
    def test_rebuildcache(self):
        result, text, asked, cache = _run('rebuildcache', download=ENTRIES[:2])
        self.assertEqual(asked, ['https://www.bootloaders.io/api/bootloaders.json'])
        self.assertEqual(text, 'Bootloaders cache rebuilt: 2 entries.')
        self.assertEqual(cache, ENTRIES[:2])

    def test_without_a_cache_the_list_is_fetched_first(self):
        result, _, asked, cache = _run(B, entries=None, download=ENTRIES)
        self.assertEqual(len(asked), 1)
        self.assertEqual(len(result['responses']), 1)
        self.assertEqual(cache, ENTRIES)

    def test_a_list_that_cannot_be_read_is_not_cached(self):
        for status, download, expected in (
                (500, ENTRIES, 'Bootloaders could not fetch its list (HTTP 500).'),
                (200, ValueError('not JSON'), 'Bootloaders could not read its list: the answer is not JSON.'),
                (200, {'detail': 'x'}, 'Bootloaders could not read its list: it holds no entries.'),
                (200, [], 'Bootloaders could not read its list: it holds no entries.')):
            with self.subTest(status=status, download=download):
                _, text, _, cache = _run('rebuildcache', entries=None, download=download, status=status)
                self.assertEqual((text, cache), (expected, None))

    def test_a_cache_that_is_not_a_list(self):
        _, text, _, _ = _run(A, entries={'not': 'a list'})
        self.assertEqual(text, 'The Bootloaders cache holds no list of entries; `@bootloaders rebuildcache` fetches it again.')


if __name__ == '__main__':
    unittest.main()
