"""attackmatrix asks an AttackMatrix API and shows its answers as tables.

The answers are shaped as the handlers in https://github.com/uforia/AttackMatrix
(attackmatrix.py) give them: `explore/<category>/<id>` an entry or
`{"error": "Key does not exist: ..."}`, `search` each category's entries that
hold every keyword, `actoroverlap` the TTPs all the actors share under each of
them, `ttpoverlap` the whole entry of each actor that has every TTP, and
`findactor` the actors with the largest subsets of the TTPs.
"""

import contextlib
import importlib
import io
import json
import sys
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402

GONE = {'error': "Key does not exist: 'T9999'"}
MATRICES = {'enterprise': {'name': ['Enterprise ATT&CK'], 'description': ['Enterprise'],
                           'url': ['https://attack.mitre.org/matrices/enterprise/']}}


def _ttp(name, url=None):
    return {'name': [name], 'url': [url]} if url else {'name': [name]}


def _actor(name, **linked):
    return dict({'Metadata': {'name': [name]}, 'Matrices': MATRICES}, **linked)


class Answer(object):
    def __init__(self, payload, status):
        self.payload, self.status_code = payload, status

    def json(self):
        return json.loads(json.dumps(self.payload))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _run(params, routes=(), status=200, settings=None, graphviz=None):
    """process(params) with each request answered by the first route found in its path.

    Returns (reply text, the reply, [(path, params)] of the requests)."""
    sent = []
    with harness._isolated(REPO_ROOT), contextlib.ExitStack() as stack:
        if graphviz is not None:
            saved = sys.modules.get('graphviz')
            sys.modules['graphviz'] = graphviz
            stack.callback(lambda: sys.modules.update({'graphviz': saved}) if saved else sys.modules.pop('graphviz'))
        command = importlib.import_module('commands.attackmatrix.command')
        for name, value in (settings or {}).items():
            setattr(command.settings, name, value)

        def get(url, params=None, **kwargs):
            path = url.split('/api/', 1)[1]
            sent.append((path, params))
            return Answer(next((payload for part, payload in routes if part in path), {}), status)
        sys.modules['requests'].get = get
        with contextlib.redirect_stdout(io.StringIO()):
            reply = command.process('@am', 'soc', 'alice', list(params), [], None)
    return '\n'.join(m['text'] for m in to_legacy(reply)['messages']), reply, sent


class UsageTests(unittest.TestCase):
    def test_no_or_an_unknown_query_type_gets_the_list(self):
        for params in ([], ['nonsense', 'x']):
            with self.subTest(params=params):
                text, _, sent = _run(params)
                self.assertTrue(text.startswith('Please specify an AttackMatrix query type: `search`'), text)
                self.assertEqual(sent, [])

    def test_an_id_that_is_not_one_is_not_sent(self):
        for params in (['mitre', '../../x'], ['mitre'], ['mitre', 'T15`66'], ['actoroverlap', 'G0007', 'G0016/..'],
                       ['ttpoverlap', 'T1566', 'a b'], ['findactor', 'T1566', 'T1071', 'T1003\nx']):
            with self.subTest(params=params):
                text, _, sent = _run(params)
                self.assertIn('Please give MITRE ATT&CK IDs', text)
                self.assertEqual(sent, [])

    def test_too_few_ids_are_said_without_a_request(self):
        self.assertEqual(_run(['findactor', 'T1566', 'T1071'])[0],
                         'Please give at least three TTPs to find the actors that have them.')
        self.assertEqual(_run(['actoroverlap', 'G0007'])[0], 'Please give at least two actors to compare.')
        self.assertEqual(_run(['ttpoverlap', 'T1566'])[0], 'Please give at least two TTPs to compare.')
        self.assertEqual(_run(['search', 'abc'])[0], 'Please give at least four characters to search AttackMatrix for.')
        for params in (['findactor', 'T1566', 'T1071'], ['actoroverlap', 'G0007'], ['search', 'abc']):
            self.assertEqual(_run(params)[2], [])

    def test_an_error_and_a_refusal_are_said(self):
        self.assertEqual(_run(['matrices'], [('explore', {'error': 'Database `not` loaded'})])[0],
                         'AttackMatrix: `Database  not  loaded`')
        self.assertEqual(_run(['matrices'], status=403)[0], 'AttackMatrix: `HTTP 403`')


class SearchTests(unittest.TestCase):
    ANSWER = {'count': 2, 'Techniques': {
        'T1566': {'Metadata': {'name': ['Phishing'], 'description': ['Adversaries may send phishing messages.'],
                               'url': ['https://attack.mitre.org/techniques/T1566']}},
        'T1598': {'Metadata': {'name': ['Phishing for Information'], 'description': ['x' * 200],
                               'url': ['javascript:alert(1)']}}}}

    def test_the_keywords_go_as_params_and_every_one_must_be_in_an_entry(self):
        text, _, sent = _run(['search', 'phishing', 'mail'], [('search', self.ANSWER)])
        self.assertEqual(sent, [('search', {'params': ['phishing', 'mail']})])
        self.assertIn('AttackMatrix entries that hold every word of `phishing mail`: 2.', text)
        self.assertIn('#### Techniques (2)', text)
        self.assertIn('| [T1566](https://attack.mitre.org/techniques/T1566) | `Phishing` | '
                      '`Adversaries may send phishing messages.` |', text)

    def test_a_link_only_for_a_web_address_and_a_long_description_is_cut(self):
        text, _, _ = _run(['search', 'phishing'], [('search', self.ANSWER)])
        self.assertIn('| `T1598` | `Phishing for Information` | `%s…` |' % ('x' * 119), text)

    def test_a_table_is_cut_to_max_rows(self):
        text, _, _ = _run(['search', 'phishing'], [('search', self.ANSWER)], settings={'MAX_ROWS': 1})
        self.assertIn('#### Techniques (2, the first 1)', text)
        self.assertNotIn('T1598', text)

    def test_nothing_found_is_said_with_the_words_cleaned(self):
        self.assertEqual(_run(['search', 'phish`ing'], [('search', {'count': 0})])[0],
                         'No AttackMatrix entry holds every word of `phish ing`.')


class MitreTests(unittest.TestCase):
    ENTRY = {'Metadata': {'name': ['Phishing'], 'description': ['Adversaries may send phishing messages.'],
                          'url': ['https://attack.mitre.org/techniques/T1566']},
             'Actors': {'G0007': _ttp('APT28', 'https://attack.mitre.org/groups/G0007')},
             'Matrices': MATRICES}

    def test_each_category_is_asked_until_one_has_it(self):
        text, _, sent = _run(['mitre', 't1566'], [('explore/Techniques/T1566', self.ENTRY), ('explore', GONE)])
        self.assertEqual([path for path, _ in sent], ['explore/Actors/T1566', 'explore/Techniques/T1566'])
        for expected in ('| **Category** | `Techniques` |', '| **MITRE ID** | [T1566](https://attack.mitre.org/techniques/T1566) |',
                         '#### Associated Actors (1)', '| [G0007](https://attack.mitre.org/groups/G0007) | `APT28` |',
                         '#### Associated Matrices (1)'):
            self.assertIn(expected, text)

    def test_an_id_no_category_has_is_said(self):
        text, _, sent = _run(['mitre', 'T9999'], [('explore', GONE)])
        self.assertEqual(text, 'AttackMatrix has no entry `T9999`.')
        self.assertEqual(len(sent), 12)

    def test_linked_entries_are_cut_to_max_rows(self):
        entry = dict(self.ENTRY, Actors={'G%04d' % i: _ttp('Actor %d' % i) for i in range(5)})
        text, _, _ = _run(['mitre', 'T1566'], [('explore/Actors', entry)], settings={'MAX_ROWS': 2})
        self.assertIn('#### Associated Actors (5, the first 2)', text)
        self.assertNotIn('G0002', text)


class OverlapTests(unittest.TestCase):
    A = _actor('APT-A', Techniques={'T1566': _ttp('Phishing'), 'T1071': _ttp('Application Layer Protocol')},
               Malwares={'S0001': _ttp('Malware one')}, Tools={'S0002': _ttp('Tool two')})
    B = _actor('APT-B', Techniques={'T1566': _ttp('Phishing'), 'T1071': _ttp('Application Layer Protocol')})

    def rows(self, text, heading):
        part = text.split('#### ' + heading + '\n\n', 1)[1].split('\n\n####')[0]
        return [line for line in part.split('\n') if line.startswith('| `')]

    def test_ttpoverlap_has_in_common_only_what_every_actor_has(self):
        for answer in ({'G0001': self.A, 'G0002': self.B}, {'G0002': self.B, 'G0001': self.A}):
            with self.subTest(order=list(answer)):
                text, _, sent = _run(['ttpoverlap', 'T1566', 'T1071'], [('ttpoverlap', answer)])
                self.assertEqual(sent, [('ttpoverlap', {'ttps': ['T1566', 'T1071']})])
                self.assertIn('2 actor(s) have all of `T1566`, `T1071`', text)
                self.assertEqual([row.split(' | ')[1] for row in self.rows(text, 'In common')], ['`T1071`', '`T1566`'])
                # Its own, also in a category with nothing in common.
                self.assertEqual([row.split(' | ')[1] for row in self.rows(text, 'Only G0001')], ['`S0001`', '`S0002`'])
                self.assertNotIn('Only G0002', text)
                self.assertNotIn('Enterprise', text)

    def test_ttpoverlap_lists_too_many_actors_instead(self):
        answer = {'G%04d' % i: self.B for i in range(3)}
        text, _, _ = _run(['ttpoverlap', 'T1566', 'T1071'], [('ttpoverlap', answer)], settings={'MAXRESULTS': 2})
        self.assertEqual(text, '3 actors have all of `T1566`, `T1071`, more than the 2 this compares: add TTPs, '
                               'or more specific ones. They are: `G0000`, `G0001`, `G0002`.')

    def test_ttpoverlap_without_an_actor_says_so(self):
        self.assertEqual(_run(['ttpoverlap', 'T1566', 'T1071'], [('ttpoverlap', {})])[0],
                         'AttackMatrix knows no actor with all of `T1566`, `T1071`.')

    def test_actoroverlap_reads_each_actor_for_its_own_ttps(self):
        common = {'Techniques': {'T1566': _ttp('Phishing')}}
        answer = {'G0001': _actor('APT-A', **common), 'G0002': _actor('APT-B', **common), 'count': 1.0}
        routes = [('actoroverlap', answer), ('explore/Actors/G0001', self.A), ('explore/Actors/G0002', self.B)]
        text, _, sent = _run(['actoroverlap', 'g0001', 'G0002'], routes)
        self.assertEqual(sent, [('actoroverlap', {'actors': ['G0001', 'G0002']}),
                                ('explore/Actors/G0001', None), ('explore/Actors/G0002', None)])
        self.assertEqual([row.split(' | ')[1] for row in self.rows(text, 'In common')], ['`T1566`'])
        self.assertEqual([row.split(' | ')[1] for row in self.rows(text, 'Only G0001')], ['`T1071`', '`S0001`', '`S0002`'])
        self.assertEqual([row.split(' | ')[1] for row in self.rows(text, 'Only G0002')], ['`T1071`'])
        self.assertNotIn('Enterprise', text)

    def test_an_actor_attackmatrix_does_not_know_is_its_error(self):
        answer = {'error': 'AttackMatrix: actor G9999 does not exist!', 'count': 0}
        self.assertEqual(_run(['actoroverlap', 'G0001', 'G9999'], [('actoroverlap', answer)])[0],
                         'AttackMatrix: `AttackMatrix: actor G9999 does not exist!`')

    def test_the_graph_is_uploaded_when_graphviz_draws_it(self):
        drawn = []

        class Digraph(object):
            def __init__(self, **kwargs):
                pass

            def attr(self, **kwargs):
                pass

            def node(self, name, label, **kwargs):
                drawn.append(name)

            def edge(self, *names):
                pass

            def pipe(self):
                return b'PNG'
        fake = types.SimpleNamespace(Digraph=Digraph)
        _, reply, _ = _run(['ttpoverlap', 'T1566', 'T1071'], [('ttpoverlap', {'G0001': self.A, 'G0002': self.B})],
                           graphviz=fake)
        self.assertEqual(reply['uploads'], [{'filename': 'TTP-overlap-for-T1566-T1071.png', 'bytes': b'PNG'}])
        self.assertEqual(sorted(set(drawn)), ['G0001', 'G0002', 'S0001', 'S0002', 'T1071', 'T1566'])


class FindactorTests(unittest.TestCase):
    MATCH = {'id': 'G0007', 'name': 'APT28', 'matching_ttps': ['T1566', 'T1071', 'T1003'], 'num_matching_ttps': 3,
             'num_given_ttps': 3, 'num_known_ttps': 91, 'matching_coverage': '100.00%', 'total_coverage': '3.30%'}

    def test_the_actors_with_their_share_of_the_ttps(self):
        text, _, sent = _run(['findactor', 'T1566', 'T1071', 'T1003'], [('findactor', {'G0007': self.MATCH, 'count': 1})])
        self.assertEqual(sent, [('findactor', {'ttps': ['T1566', 'T1071', 'T1003']})])
        self.assertIn('| `G0007` | `APT28` | `T1566, T1071, T1003` | `3/3 (100.00%)` | `3/91 (3.30%)` |', text)

    def test_no_actor_is_said(self):
        self.assertEqual(_run(['findactor', 'T1566', 'T1071', 'T1003'], [('findactor', {})])[0],
                         'AttackMatrix knows no actor with enough of `T1566`, `T1071`, `T1003`.')


class MatricesTests(unittest.TestCase):
    def test_the_loaded_databases(self):
        answer = {'Metadata': {'name': 'AttackMatrix API', 'matrices': {
            'enterprise': {'Metadata': {'name': ['Enterprise ATT&CK'], 'description': ['Enterprise networks']}}}}}
        for querytype in ('matrices', 'config'):
            text, _, sent = _run([querytype], [('explore', answer)])
            self.assertEqual(sent, [('explore/', None)])
            self.assertIn('AttackMatrix has 1 databases loaded.', text)
            self.assertIn('| `Enterprise ATT&CK` | `Enterprise networks` |', text)


if __name__ == '__main__':
    unittest.main()
