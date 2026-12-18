"""mwdb asks the MWDB API with `requests` and returns structured records.

No answer of the live API is recorded here yet (#348): the answers below are
built from the fields of mwdb-core's response schemas (mwdb/schema/file.py,
config.py, blob.py, object.py), not copied from a real lookup.
"""

import copy
import importlib
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.append(str(REPO_ROOT))

from matterbot_structured import to_legacy  # noqa: E402

API = 'https://mwdb.cert.pl/api/'
KEY = 'test-key-0123'
SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'
MD5 = '44d88612fea8a8f36de82e1278abb02f'
PARENT = 'aa' * 32
BLOB = 'bb' * 32

FILE = {
    'id': SHA256, 'type': 'file', 'tags': [{'tag': 'eicar'}, {'tag': 'test'}],
    'upload_time': '2020-01-01T00:00:00+00:00', 'favorite': False, 'parents': [], 'children': [],
    'attributes': [], 'share_3rd_party': True,
    'file_name': 'eicar.com', 'alt_names': [], 'file_size': 68, 'file_type': 'EICAR virus test files',
    'md5': MD5, 'sha1': '3395856ce81f2b7382dee72602f798b642f14140', 'sha256': SHA256,
    'sha512': 'cc' * 64, 'crc32': '6851cf3c', 'ssdeep': '3:a+JraNvsgzsVqSwHq9:tJuOgzsko', 'latest_config': None,
}
# What object/<id> answers: the part every kind of object has.
OBJECT_KEYS = ('id', 'type', 'tags', 'upload_time', 'favorite', 'parents', 'children', 'attributes',
               'share_3rd_party')
CONFIG = {
    'id': SHA256, 'type': 'static_config', 'tags': [{'tag': 'family:emotet'}],
    'upload_time': '2021-02-03T04:05:06+00:00', 'favorite': False,
    'parents': [{'id': PARENT, 'type': 'file', 'tags': [{'tag': 'ripped:emotet'}],
                 'upload_time': '2021-02-03T04:00:00+00:00'}],
    'children': [], 'attributes': [], 'share_3rd_party': True,
    'family': 'emotet', 'config_type': 'static', 'cfg': {'urls': ['http://c2.example/']},
}
BLOB_LIST = {'blobs': [{
    'id': BLOB, 'type': 'text_blob', 'tags': [], 'upload_time': '2022-03-04T05:06:07+00:00',
    'blob_name': 'strings', 'blob_size': 1234, 'blob_type': 'dyn_cfg', 'last_seen': '2022-03-05T00:00:00+00:00',
}]}
BLOB_OBJECT = {
    'id': BLOB, 'type': 'text_blob', 'tags': [], 'upload_time': '2022-03-04T05:06:07+00:00', 'favorite': False,
    'parents': [{'id': PARENT, 'type': 'file', 'tags': [{'tag': 'runnable:win32:exe'}, {'tag': 'emotet'}],
                 'upload_time': '2021-02-03T04:00:00+00:00'}],
    'children': [], 'attributes': [], 'share_3rd_party': True,
}


def _generic(data):
    return {key: data[key] for key in OBJECT_KEYS}


class FakeResponse(object):
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code
        self.headers = {}
        self.content = b'PK-zip-bytes'

    def json(self):
        if isinstance(self.payload, Exception):
            raise self.payload
        return copy.deepcopy(self.payload)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _process(params, answers, key=KEY):
    """Run process() with `answers`: {path under the API: payload or (payload, status)}.

    A path that is not listed answers 404. Returns (result, requests made), each
    request as (path, params, headers, allow_redirects).
    """
    sent = []
    real = sys.modules.get('requests')
    fake = types.ModuleType('requests')

    def get(url, headers=None, params=None, timeout=None, allow_redirects=True):
        assert url.startswith(API), url
        path = url[len(API):]
        sent.append((path, params, dict(headers or {}), allow_redirects))
        answer = answers.get(path, ({'message': 'Object not found'}, 404))
        if isinstance(answer, Exception):
            raise answer
        return FakeResponse(*answer) if isinstance(answer, tuple) else FakeResponse(answer)
    fake.get = get
    sys.modules['requests'] = fake
    sys.modules.pop('commands.mwdb.command', None)
    try:
        command = importlib.import_module('commands.mwdb.command')
        command.settings.APIURL = {'mwdb': {'url': API, 'key': key}}
        return command.process('@mwdb', 'soc', 'alice', params, [], None), sent
    finally:
        sys.modules.pop('commands.mwdb.command', None)
        if real is not None:
            sys.modules['requests'] = real
        else:
            del sys.modules['requests']


def _text(result):
    return '\n'.join(message['text'] for message in to_legacy(result)['messages'])


class HashTests(unittest.TestCase):
    def test_a_file_found_by_its_sha256(self):
        result, sent = _process([SHA256], {
            f'object/{SHA256}': _generic(FILE), f'file/{SHA256}': FILE,
            f'file/{SHA256}/download/zip': {}})
        self.assertEqual([path for path, *_ in sent],
                         [f'object/{SHA256}', f'file/{SHA256}', f'file/{SHA256}/download/zip'])
        text = _text(result)
        self.assertIn(f'Lookup of `{SHA256}`:', text)
        for row in ('| **Filename** | `eicar.com` |', '| **Size** | `68` |', '| **Filetype** | `EICAR virus test files` |',
                    '| **Tags** | `eicar, test` |', f'| **MD5** | `{MD5}` |', '| **SSDEEP** | `3:a+JraNvsgzsVqSwHq9:tJuOgzsko` |'):
            self.assertIn(row, text)
        self.assertEqual(result['uploads'], [{'filename': f'mwdb-{SHA256}.zip', 'bytes': b'PK-zip-bytes'}])
        self.assertIn(f'Sample attached: `mwdb-{SHA256}.zip`', text)

    def test_an_id_with_a_line_break_is_refused(self):
        # `$` matches before a final line break: the id is matched whole, so it never reaches a path or the reply.
        broken = dict(FILE, id=SHA256 + '\n')
        result, sent = _process([SHA256], {f'object/{SHA256}': _generic(broken), f'file/{SHA256}': broken})
        self.assertEqual(_text(result), 'Failed MWDB lookup, try again later ...')
        self.assertEqual([path for path, *_ in sent], [f'object/{SHA256}'])

    def test_another_hash_asks_for_the_file_at_once(self):
        result, sent = _process([MD5.upper()], {f'file/{MD5}': FILE})
        # The download is asked for by the id MWDB answered, not by what was typed.
        self.assertEqual([path for path, *_ in sent], [f'file/{MD5}', f'file/{SHA256}/download/zip'])
        self.assertIn('| **Filename** | `eicar.com` |', _text(result))
        self.assertNotIn('uploads', result)

    def test_a_config_found_by_its_id(self):
        result, sent = _process([SHA256], {f'object/{SHA256}': _generic(CONFIG), f'config/{SHA256}': CONFIG})
        self.assertEqual([path for path, *_ in sent], [f'object/{SHA256}', f'config/{SHA256}'])
        text = _text(result)
        for row in ('| **Type** | `static` |', '| **Malware Family** | `emotet` |', '| **Tags** | `family:emotet` |',
                    f'| **Parents** | `{PARENT}` |'):
            self.assertIn(row, text)
        self.assertNotIn('c2.example', text)

    def test_the_first_answer_is_used_when_the_second_has_none(self):
        result, _ = _process([SHA256], {f'object/{SHA256}': _generic(CONFIG)})
        self.assertIn('| **Tags** | `family:emotet` |', _text(result))

    def test_an_unknown_hash_is_silent(self):
        result, sent = _process([SHA256], {})
        self.assertEqual(result, {'messages': []})
        self.assertEqual(len(sent), 1)

    def test_the_key_travels_in_a_header_and_redirects_are_not_followed(self):
        _, sent = _process([SHA256], {f'object/{SHA256}': _generic(FILE), f'file/{SHA256}': FILE})
        for path, params, headers, allow_redirects in sent:
            self.assertEqual(headers['Authorization'], f'Bearer {KEY}')
            self.assertNotIn(KEY, path + repr(params))
            self.assertFalse(allow_redirects)

    def test_an_id_that_is_not_an_id_is_not_put_in_a_path(self):
        hostile = dict(FILE, id='../../user/admin')
        result, sent = _process([MD5], {f'file/{MD5}': hostile})
        self.assertEqual(len(sent), 1)
        self.assertEqual(_text(result), 'Failed MWDB lookup, try again later ...')

    def test_text_from_the_api_stays_in_its_cell(self):
        hostile = dict(FILE, file_name='x` @all [p](https://evil.example/) |y\nz',
                       tags=[{'tag': '`@channel`|'}])
        text = _text(_process([MD5], {f'file/{MD5}': hostile})[0])
        row = next(line for line in text.split('\n') if line.startswith('| **Filename**'))
        self.assertEqual(row.count('|'), 3)
        self.assertEqual(row.count('`'), 2)
        self.assertIn('| **Tags** | `@channel¦` |', text)


class SearchTests(unittest.TestCase):
    def test_words_are_searched_for_in_the_text_blobs(self):
        result, sent = _process(['8.8.8[.]8', 'c2.example'], {'blob': BLOB_LIST, f'object/{BLOB}': BLOB_OBJECT})
        self.assertEqual(sent[0][:2], ('blob', {'query': 'multi:"8.8.8.8 c2.example"'}))
        self.assertEqual(sent[1][0], f'object/{BLOB}')
        text = _text(result)
        self.assertIn('Text blobs that hold `8.8.8.8 c2.example`:', text)
        self.assertIn('| Name | Type | Size | Submitted | Tags | Parents |', text)
        self.assertIn(f'| `strings` | `dyn_cfg` | `1234` | `2022-03-04T05:06:07+00:00` | - | '
                      f'`{PARENT} (runnable:win32:exe, emotet)` |', text)

    def test_blob_and_a_word_that_is_no_hash_search_too(self):
        for params in (['blob', SHA256], ['notahash'], ['hash', 'one', 'two']):
            _, sent = _process(params, {})
            self.assertEqual(sent[0][0], 'blob', params)

    def test_the_phrase_cannot_be_closed_from_inside(self):
        _, sent = _process(['a"', 'OR', 'tag:x\\'], {})
        self.assertEqual(sent[0][1], {'query': 'multi:"a OR tag:x"'})

    def test_no_blob_is_silent(self):
        self.assertEqual(_process(['nothing'], {'blob': {'blobs': []}})[0], {'messages': []})

    def test_a_blob_whose_parents_cannot_be_had_is_still_listed(self):
        text = _text(_process(['word'], {'blob': BLOB_LIST, f'object/{BLOB}': ({}, 500)})[0])
        self.assertIn('| `strings` | `dyn_cfg` | `1234` | `2022-03-04T05:06:07+00:00` | - | - |', text)


class FailureTests(unittest.TestCase):
    def test_replies_for_what_mwdb_refuses(self):
        for status, reply in ((401, 'MWDB did not accept the API key, or the key may not do this lookup.'),
                              (403, 'MWDB did not accept the API key, or the key may not do this lookup.'),
                              (429, 'MWDB lookup limit reached, try again later ...'),
                              (500, 'Failed MWDB lookup, try again later ...')):
            self.assertEqual(_text(_process([SHA256], {f'object/{SHA256}': ({}, status)})[0]), reply)

    def test_an_answer_that_is_not_an_object_of_a_known_kind(self):
        for payload in ({}, [], dict(_generic(FILE), type='user')):
            self.assertEqual(_text(_process([SHA256], {f'object/{SHA256}': payload})[0]),
                             'Failed MWDB lookup, try again later ...')

    def test_an_exception_is_not_shown(self):
        error = RuntimeError(f'GET {API}object/x failed for Bearer {KEY}')
        with self.assertLogs('MatterBot', level='ERROR'):
            text = _text(_process([SHA256], {f'object/{SHA256}': error})[0])
        self.assertEqual(text, 'The MWDB lookup failed; see the bot log for details.')

    def test_without_a_key_nothing_is_asked(self):
        result, sent = _process([SHA256], {}, key=None)
        self.assertEqual(_text(result), 'Error: the MWDB module requires a valid API key.')
        self.assertEqual(sent, [])

    def test_a_mode_without_a_value_and_no_words_at_all(self):
        self.assertEqual(_text(_process(['hash'], {})[0]), 'MWDB Error: please specify what `hash` to search for!')
        self.assertEqual(_process([], {})[0], {'messages': []})


if __name__ == '__main__':
    unittest.main()
