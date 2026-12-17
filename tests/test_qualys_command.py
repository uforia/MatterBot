"""The qualys module on Qualys CyberSecurity Asset Management's API v2.

The answers here follow the samples in Qualys's reference for the asset search
(Get Host Details of All Assets, /rest/2.0/search/am/asset), with values reserved
for documentation. None of them was recorded from the API.
"""

import csv
import importlib
import io
import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

AUTH = 'https://gateway.qg1.apps.qualys.com/auth'
SEARCH = 'https://gateway.qg1.apps.qualys.com/rest/2.0/search/am/asset'
ASSET = {'assetId': 6920718, 'assetName': 'SRV01', 'address': '192.0.2.10', 'dnsName': 'srv01.example.com',
         'hardware': {'category2': 'Virtual Machine', 'manufacturer': 'VMware'},
         'operatingSystem': {'osName': 'Ubuntu 24.04'},
         'openPortListData': {'openPort': [{'port': 443, 'protocol': 'TCP', 'detectedService': 'https'},
                                           {'port': 22, 'protocol': 'TCP', 'detectedService': 'ssh'},
                                           {'port': 111, 'protocol': 'UDP', 'detectedService': 'rpc_udp'}]},
         'networkInterfaceListData': {'networkInterface': [{'addressIpV4': '192.0.2.10', 'addressIpV6': None},
                                                           {'addressIpV4': '192.0.2.11', 'addressIpV6': '2001:db8::11'}]},
         'tagList': {'tag': [{'tagId': 1, 'tagName': 'Production'}, {'tagId': 2, 'tagName': 'Cloud Agent'}]},
         'riskScore': 690, 'criticality': {'score': 4}, 'sensorLastUpdatedDate': '2026-12-01T00:00:00.000Z'}
FOUND = {'responseMessage': 'Valid API Access', 'count': 1, 'responseCode': 'SUCCESS', 'lastSeenAssetId': 6920718,
         'hasMore': 0, 'assetListData': {'asset': [ASSET]}}


def _software(*installs, asset_id=1, name='SRV01', tags=('Production', 'Cloud Agent')):
    return {'assetId': asset_id, 'assetName': name, 'address': '192.0.2.%d' % (asset_id,), 'dnsName': name.lower() + '.example.com',
            'tagList': {'tag': [{'tagName': tag} for tag in tags]},
            'softwareListData': {'software': [{'discoveredName': d, 'fullName': f, 'version': v} for d, f, v in installs]}}


def _run(params, answers=(FOUND,), token='jwt.token.value', token_status=201, settings=None):
    """Returns (the result, its text, requests made). Each search takes the next answer: a dict, or (status, body)."""
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module('commands.qualys.command')
        command.settings.APIURL['qualys'].update({'username': 'soc-bot', 'password': 'pass word/1'})
        for name, value in (settings or {}).items():
            if name == 'APIURL':
                command.settings.APIURL['qualys'].update(value)
            else:
                setattr(command.settings, name, value)
        asked, queue = [], list(answers)

        def post(url, headers=None, data=None, **kwargs):
            asked.append({'url': url, 'headers': headers or {}, 'data': data})
            if url.endswith('/auth'):
                response = harness._Response(token_status, {})
                response.__class__ = type('Token', (harness._Response,), {'content': property(lambda self: token.encode())})
                return response
            answer = queue.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            status, body = answer if isinstance(answer, tuple) else (200, answer)
            return harness._Response(status, body)

        command.requests.post = post
        result = command.process('@qualys', 'soc', 'alice', list(params), [], None)
        return result, '\n'.join(m['text'] for m in to_legacy(result)['messages']), asked


def _fields(section):
    return [(field['name'], field['value'], field.get('stixtype')) for field in section['records'][0]['fields']]


class RequestTests(unittest.TestCase):
    def test_the_token_and_the_search(self):
        _, _, asked = _run(['ip', '192.0.2[.]10'])
        self.assertEqual((asked[0]['url'], asked[0]['data']), (AUTH, 'username=soc-bot&password=pass+word%2F1&token=true'))
        self.assertEqual(asked[1]['url'], SEARCH)
        self.assertEqual(asked[1]['headers'], {'Accept': 'application/json', 'Content-Type': 'application/json',
                                               'Authorization': 'Bearer jwt.token.value'})
        self.assertEqual(json.loads(asked[1]['data']),
                         {'filters': [{'field': 'interfaces.address', 'operator': 'EQUALS', 'value': '192.0.2.10'}]})

    def test_the_filters_of_each_query_type(self):
        _, _, asked = _run(['host', 'Srv01'])
        self.assertEqual(json.loads(asked[1]['data']), {'filters': [
            {'field': 'asset.name', 'operator': 'EQUALS', 'value': 'srv01'},
            {'field': 'asset.name', 'operator': 'CONTAINS', 'value': 'SRV01'}], 'operation': 'OR'})
        for querytype in ('software', 'sw', 'publisher'):
            with self.subTest(querytype=querytype):
                _, _, asked = _run([querytype, 'Open', 'SSL'], answers=({},))
                self.assertEqual(asked[1]['url'], SEARCH + '?includeFields=assetName,dnsName,address,software,tag')
                self.assertEqual(json.loads(asked[1]['data']), {'filters': [
                    {'field': 'software.' + name, 'operator': 'CONTAINS', 'value': 'open ssl'}
                    for name in ('name', 'product', 'publisher')], 'operation': 'OR'})

    def test_a_settings_py_that_names_the_api_base(self):
        _, _, asked = _run(['ip', '192.0.2.10'], settings={'APIURL': {'am': 'https://qualys.example.org/rest/2.0/'}})
        self.assertEqual(asked[1]['url'], 'https://qualys.example.org/rest/2.0/search/am/asset')


class ReplyTests(unittest.TestCase):
    def test_an_asset(self):
        result, _, _ = _run(['ip', '192.0.2.10'])
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']), ('Qualys ip search for `192.0.2.10`: 1 asset.', 'kv'))
        self.assertNotIn('paragraph', section)
        self.assertEqual(_fields(section), [
            ('Name', 'SRV01', None), ('Host Name', 'srv01.example.com', 'domain-name'), ('IP Address', '192.0.2.10', 'ipv4-addr'),
            ('Other Addresses', '192.0.2.11, 2001:db8::11', None), ('Hardware', 'Virtual Machine (VMware)', None),
            ('OS', 'Ubuntu 24.04', None), ('Services', '22/TCP ssh, 443/TCP https, 111/UDP rpc_udp', None),
            ('Tags', 'Cloud Agent, Production', None), ('TruRisk Score', '690', None), ('Criticality', '4', None),
            ('Last Update', '2026-12-01T00:00:00.000Z', None)])
        self.assertEqual(json.loads(result['uploads'][0]['bytes']), [ASSET])
        self.assertTrue(result['uploads'][0]['filename'].startswith('qualys-ip-'))

    def test_many_assets(self):
        assets = [dict(ASSET, assetName='SRV%02d' % n) for n in range(12)]
        result, _, _ = _run(['host', 'srv'], answers=(dict(FOUND, hasMore=1, assetListData={'asset': assets}),),
                            settings={'MAX_ASSETS': 3})
        sections = result['responses']
        self.assertEqual(len(sections), 3)
        self.assertEqual(sections[0]['preamble'], 'Qualys host search for `srv`: 12 assets.')
        self.assertEqual([s['paragraph'] for s in sections], ['Asset 1 of 12', 'Asset 2 of 12', 'Asset 3 of 12'])
        self.assertEqual(sections[-1]['raw_markdown'], '_The JSON file has all 12._ _Qualys has more assets than it sent._')

    def test_software(self):
        page1 = dict(FOUND, hasMore='1', lastSeenAssetId=2, assetListData={'asset': [
            _software(('openssl', 'OpenSSL 3.0', '3.0.13'), ('python3', 'Python 3', '3.12'), asset_id=1),
            _software(('openssl', '', '3.0.13'), ('libssl3', '', '3.0.2'), asset_id=2, name='SRV02', tags=('Test',))]})
        page2 = dict(FOUND, hasMore=0, assetListData={'asset': [_software(('', 'OpenSSL 1.1', ''), asset_id=3, name='SRV03', tags=())]})
        result, _, asked = _run(['sw', 'ssl'], answers=(page1, page2))
        self.assertEqual(asked[2]['url'], SEARCH + '?includeFields=assetName,dnsName,address,software,tag&lastSeenAssetId=2')
        section = result['responses'][0]
        self.assertEqual((section['preamble'], section['render']), ('Qualys software search for `ssl`: 3 assets.', 'table'))
        self.assertEqual([[f['value'] for f in r['fields']] for r in section['records']],
                         [['Libssl3', '3.0.2', '1'], ['Openssl', '3.0.13', '2'], ['Openssl 1.1', 'Unknown', '1']])
        upload = result['uploads'][0]
        self.assertTrue(upload['filename'].startswith('qualys-software-ssl-'))
        self.assertEqual(list(csv.reader(io.StringIO(upload['bytes'].decode()))), [
            ['IP Address', 'Hostname', 'Asset Name', 'Product', 'Version', 'Tags'],
            ['192.0.2.1', 'srv01.example.com', 'SRV01', 'Openssl', '3.0.13', 'Production'],
            ['192.0.2.2', 'srv02.example.com', 'SRV02', 'Openssl', '3.0.13', 'Test'],
            ['192.0.2.2', 'srv02.example.com', 'SRV02', 'Libssl3', '3.0.2', 'Test'],
            ['192.0.2.3', 'srv03.example.com', 'SRV03', 'Openssl 1.1', 'Unknown', '']])

    def test_software_paging_stops(self):
        looping = dict(FOUND, hasMore=1, lastSeenAssetId=7, assetListData={'asset': [_software(('openssl', '', '3'))]})
        result, _, asked = _run(['sw', 'openssl'], answers=(looping, looping))
        self.assertEqual(len(asked), 3, 'the token, the search and one page: the next page names the same last asset')
        self.assertEqual(result['responses'][0]['raw_markdown'], '_Qualys has more assets than the bot asked for (`MAX_PAGES`)._')
        pages = [dict(looping, lastSeenAssetId=n) for n in range(10)]
        _, _, asked = _run(['sw', 'openssl'], answers=pages, settings={'MAX_PAGES': 3})
        self.assertEqual(len(asked), 4, 'the token and three pages')

    def test_the_software_table_is_cut_and_a_query_becomes_a_safe_file_name(self):
        installs = [('../tool/%02d' % n, '', '1') for n in range(8)]
        answers = (dict(FOUND, assetListData={'asset': [_software(*installs)]}),)
        result, _, _ = _run(['sw', '../tool'], answers=answers, settings={'MAX_ROWS': 5})
        self.assertTrue(result['uploads'][0]['filename'].startswith('qualys-software-tool-'), result['uploads'][0]['filename'])
        section = result['responses'][0]
        self.assertEqual((len(section['records']), section['raw_markdown']), (5, '_The CSV file has all 8 versions._'))

    def test_nothing_found(self):
        for params, answers, expected in (
                (['ip', '192.0.2.10'], ({'responseCode': 'SUCCESS', 'count': 0, 'assetListData': {'asset': []}},),
                 'No Qualys assets were found for ip `192.0.2.10`.'),
                (['host', 'srv01'], ((200, ValueError('empty')),), 'Qualys answered with something that is not a JSON object.'),
                (['sw', 'openssl'], (dict(FOUND, assetListData={'asset': [_software(('python3', '', '3'))]}),),
                 'Qualys found 1 asset for `openssl`, but no software whose name contains it.')):
            with self.subTest(params=params):
                self.assertEqual(_run(params, answers=answers)[1], expected)


class InputTests(unittest.TestCase):
    def test_usage_and_bad_input_ask_nothing(self):
        usage = 'Usage: `@qualys <ip|host|software> <value>`, or a bare IP address. `sw` and `publisher` are `software`.'
        for params, expected in (
                ([], usage),
                (['hello'], 'Qualys: unknown query type `hello`. ' + usage),
                (['ip'], 'Usage: `@qualys ip <IP address>`.'),
                (['ip', 'srv`01'], 'Qualys: `srv 01` is not an IP address.'),
                (['sw'], 'Usage: `@qualys software <name>`.'),
                (['host', ' '], 'Usage: `@qualys host <host name>`.'),
                (['domain', 'example.com'], 'Qualys: the domain search is not implemented, because of how the Qualys API '
                                            'handles external (EASM) assets. Search by `host` instead.')):
            with self.subTest(params=params):
                _, text, asked = _run(params)
                self.assertEqual((text, asked), (expected, []))

    def test_not_configured(self):
        _, text, asked = _run(['ip', '192.0.2.10'], settings={'APIURL': {'username': '<your-username>'}})
        self.assertEqual((text, asked), ('Qualys is not configured. Set `username` and `password` in `settings.py`.', []))


class FailureTests(unittest.TestCase):
    def test_no_token(self):
        for kwargs in ({'token': 'Authentication Failure'}, {'token_status': 401}, {'token': '  '}):
            with self.subTest(kwargs=kwargs):
                _, text, asked = _run(['ip', '192.0.2.10'], **kwargs)
                self.assertEqual(text, 'The Qualys module could not obtain a valid JWT token. '
                                       'Check your credentials and/or subscription permissions.')
                self.assertEqual(len(asked), 1)

    def test_what_qualys_says_is_wrong(self):
        for answer, expected in (
                ({'responseCode': 'FAILED', 'responseMessage': 'Invalid `filter` field'},
                 'Qualys did not return a successful result: `Invalid  filter  field`.'),
                ((403, {'responseCode': 'FORBIDDEN'}), 'Qualys did not return a successful result.'),
                ((502, ValueError('html')), 'Qualys answered with HTTP 502.'),
                (ConnectionError('soc-bot pass word/1'), 'The Qualys lookup failed; see the bot log for details.')):
            with self.subTest(expected=expected):
                result, text, _ = _run(['ip', '192.0.2.10'], answers=(answer,))
                self.assertEqual(text, expected)
                self.assertNotIn('uploads', result)


if __name__ == '__main__':
    unittest.main()
