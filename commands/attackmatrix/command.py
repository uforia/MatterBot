#!/usr/bin/env python3
"""What the reply shows.

`search`: a table per category of the entries that hold every keyword (MITRE
ID linked to its page, name, description), at most `MAX_ROWS` each. `mitre`:
the entry as one record, then a table per category of what it is linked to, at
most `MAX_ROWS` each. `actoroverlap` and `ttpoverlap`: the actors, the TTPs
they have in common and those of each alone, as tables (the other actors and
the matrices an entry is in are not TTPs), and the overlap as a PNG when
graphviz is installed; `ttpoverlap` compares at most `MAXRESULTS` actors.
`findactor`: the actors that have some of the TTPs, the most first, at most
`MAX_ROWS`. `matrices`: the databases loaded. AttackMatrix's errors are said
in a code span.
"""

import logging
import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
_pkg = __package__ or Path(__file__).parent.name
def _load(module_name):
    try:
        return import_module(f".{module_name}", package=_pkg)
    except ModuleNotFoundError:
        try:
            return import_module(module_name)
        except ModuleNotFoundError:
            return None
_defaults = _load("defaults")
_settings = _load("settings")
_settings_dict = {
    k: v
    for mod in (_defaults, _settings)
    if mod
    for k, v in vars(mod).items()
    if not k.startswith("__")
}
settings = SimpleNamespace(**_settings_dict)
### Loader end, actual module functionality starts here

log = logging.getLogger('MatterBot')

QUERYTYPES = ('search', 'mitre', 'actoroverlap', 'ttpoverlap', 'findactor', 'matrices', 'config')
# The categories AttackMatrix files its entries under (`categories` in attackmatrix.py), in the order shown.
CATEGORIES = ('Actors', 'Techniques', 'Malwares', 'Tools', 'Mitigations', 'Tactics', 'Data Sources',
              'Case Studies', 'Campaigns', 'Detection Rules', 'Code Snippets', 'Matrices')
# Not what an actor does: the other actors and the matrices an entry is in.
_NOT_TTPS = ('Actors', 'Matrices')
_ID_RE = re.compile(r'^[A-Z0-9][A-Z0-9._-]{0,31}$')
_URL_RE = re.compile(r'^https?://[^\s()\[\]<>`|]+$')
_STRIP_RE = re.compile('[`|\n\r\'"]')
_DESCRIPTION = 120
_SOURCE = 'AttackMatrix'
_FAILED = 'The AttackMatrix lookup failed; see the bot log for details.'
_USAGE = 'Please specify an AttackMatrix query type: `' + '`, `'.join(QUERYTYPES) + '`.'


class _Refused(Exception):
    """AttackMatrix answered, but not with what was asked: the reply says what it said."""


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _max_rows():
    try:
        return max(1, int(getattr(settings, 'MAX_ROWS', 25)))
    except (TypeError, ValueError):
        return 25


def _joined(value):
    """AttackMatrix keeps a name, a description and a URL as a list."""
    values = value if isinstance(value, list) else [value]
    return ', '.join(str(item) for item in values if item not in (None, ''))


def _meta(entry, key):
    meta = entry.get('Metadata') if isinstance(entry, dict) else None
    return _joined(meta.get(key)) if isinstance(meta, dict) else ''


def _short(text):
    return text if len(text) <= _DESCRIPTION else text[:_DESCRIPTION - 1] + '…'


def _first_url(value):
    for url in value if isinstance(value, list) else [value]:
        if isinstance(url, str) and _URL_RE.match(url.strip()):
            return url.strip()
    return None


def _id_field(mitreid, urls):
    """The ID, as a link to its page when both are plain enough to sit in a Markdown link."""
    url = _first_url(urls)
    if url and _ID_RE.match(str(mitreid)):
        return {'name': 'MITRE ID', 'value': '[%s](%s)' % (mitreid, url), 'stixtype': 'x-mb:markdown'}
    return {'name': 'MITRE ID', 'value': mitreid}


def _get(path, params=None):
    """AttackMatrix's answer to <url>/<path>. Raises _Refused when it answers with an error."""
    url = settings.APIURL['attackmatrix']['url'].rstrip('/') + '/' + path
    with requests.get(url, params=params, headers={'Accept': settings.CONTENTTYPE}, timeout=(10, 30)) as response:
        if response.status_code != 200:
            raise _Refused('HTTP %d' % response.status_code)
        answer = response.json()
    if isinstance(answer, dict) and answer.get('error'):
        raise _Refused(answer['error'])
    if not isinstance(answer, dict):
        raise _Refused('an answer that is not an object')
    return answer


def _ids(words):
    """The words as MITRE IDs, or None when one of them is not one."""
    ids = [word.strip().upper() for word in words]
    return ids if ids and all(_ID_RE.match(mitreid) for mitreid in ids) else None


def _ttps(entry):
    """{category: {id: entry}} of what an actor is linked to, other actors and matrices left out."""
    ttps = {}
    for category in CATEGORIES:
        linked = entry.get(category) if isinstance(entry, dict) else None
        if category not in _NOT_TTPS and isinstance(linked, dict) and linked:
            ttps[category] = {mitreid: item for mitreid, item in linked.items() if isinstance(item, dict)}
    return ttps


def _ttp_records(ttps, leave_out=None):
    leave_out = leave_out or {}
    records = []
    for category, linked in ttps.items():
        for mitreid in sorted(linked):
            if mitreid not in leave_out.get(category, {}):
                records.append({'fields': [
                    {'name': 'Type', 'value': category},
                    _id_field(mitreid, linked[mitreid].get('url')),
                    {'name': 'Name', 'value': _joined(linked[mitreid].get('name'))},
                ]})
    return records


def _graph(filename, actors, unique, common):
    """The overlap as a PNG upload, or [] when graphviz (the package or its `dot`) is not there."""
    try:
        import graphviz
    except ImportError:
        log.warning("attackmatrix: graphviz is not installed; the overlap goes out without its graph")
        return []
    graph = graphviz.Digraph(comment=filename, format='png')
    graph.attr(layout='sfdp', overlap='prism')
    for actor, name in actors.items():
        graph.node(actor, '%s\n%s' % (actor, name), style='filled', fillcolor='#000080', fontcolor='white')
        for linked in unique.get(actor, {}).values():
            for ttp, entry in linked.items():
                graph.node(ttp, '%s\n%s' % (ttp, _joined(entry.get('name'))), shape='box', style='filled',
                           fillcolor='#800000', fontcolor='white')
                graph.edge(actor, ttp)
    for linked in common.values():
        for ttp, entry in linked.items():
            graph.node(ttp, '%s\n%s' % (ttp, _joined(entry.get('name'))), shape='box', style='filled',
                       fillcolor='#008000', fontcolor='white')
            for actor in actors:
                graph.edge(actor, ttp)
    try:
        return [{'filename': filename, 'bytes': graph.pipe()}]
    except Exception:
        log.exception("attackmatrix: graphviz could not draw the overlap")
        return []


def _overlap(preamble, actors, common, unique, filename):
    """The actors, the TTPs they have in common, then each one's own, as tables; the graph as an upload."""
    responses = [{'preamble': preamble, 'render': 'table', 'records': [
        {'fields': [{'name': 'MITRE ID', 'value': actor}, {'name': 'Name', 'value': name}]}
        for actor, name in actors.items()]}]
    records = _ttp_records(common)
    responses.append({'paragraph': 'In common', 'records': records, 'render': 'table'} if records else
                     {'paragraph': 'In common', 'preamble': 'They have no TTP in common.'})
    for number, actor in enumerate(actors, 1):
        # A heading is Markdown: an ID AttackMatrix sent is named in it only when it is one.
        heading = 'Only %s' % (actor if _ID_RE.match(actor) else 'actor %d' % number)
        if unique.get(actor) is None:
            responses.append({'paragraph': heading, 'preamble': 'AttackMatrix did not return its entry.'})
            continue
        records = _ttp_records(unique[actor])
        if records:
            responses.append({'paragraph': heading, 'records': records, 'render': 'table'})
    result = {'source': _SOURCE, 'responses': responses}
    uploads = _graph(filename, actors, unique, common)
    if uploads:
        result['uploads'] = uploads
    return result


def _matrices():
    matrices = (_get('explore/').get('Metadata') or {}).get('matrices')
    matrices = matrices if isinstance(matrices, dict) else {}
    records = [{'fields': [{'name': 'Matrix', 'value': _meta(matrix, 'name')},
                           {'name': 'Description', 'value': _meta(matrix, 'description')}]}
               for matrix in matrices.values() if isinstance(matrix, dict)]
    if not records:
        return _text('AttackMatrix has no database loaded.')
    return {'source': _SOURCE, 'responses': [{
        'preamble': 'AttackMatrix has %d databases loaded.' % len(records), 'records': records, 'render': 'table'}]}


def _search(keywords):
    answer = _get('search', {'params': keywords})
    quoted = _plain(' '.join(keywords), 100)
    most, responses, total = _max_rows(), [], 0
    for category in CATEGORIES:
        entries = answer.get(category)
        entries = {key: entry for key, entry in entries.items() if isinstance(entry, dict)} \
            if isinstance(entries, dict) else {}
        if not entries:
            continue
        total += len(entries)
        records = [{'fields': [
            _id_field(mitreid, (entries[mitreid].get('Metadata') or {}).get('url')),
            {'name': 'Name', 'value': _meta(entries[mitreid], 'name')},
            {'name': 'Description', 'value': _short(_meta(entries[mitreid], 'description'))},
        ]} for mitreid in sorted(entries)[:most]]
        shown = '' if len(entries) <= most else ', the first %d' % most
        responses.append({'paragraph': '%s (%d%s)' % (category, len(entries), shown),
                          'records': records, 'render': 'table'})
    if not responses:
        return _text('No AttackMatrix entry holds every word of `%s`.' % quoted)
    responses[0]['preamble'] = 'AttackMatrix entries that hold every word of `%s`: %d.' % (quoted, total)
    return {'source': _SOURCE, 'responses': responses}


def _mitre(mitreid):
    for category in CATEGORIES:
        try:
            entry = _get('explore/%s/%s' % (category, mitreid))
        except _Refused as refused:
            if str(refused).startswith('Key does not exist'):
                continue
            raise
        if 'Metadata' not in entry:
            continue
        responses = [{'preamble': 'AttackMatrix entry `%s`:' % mitreid, 'records': [{'fields': [
            {'name': 'Category', 'value': category},
            _id_field(mitreid, (entry.get('Metadata') or {}).get('url')),
            {'name': 'Name', 'value': _meta(entry, 'name')},
            {'name': 'Description', 'value': _meta(entry, 'description')},
        ]}], 'render': 'kv'}]
        most = _max_rows()
        for linked_category in CATEGORIES:
            linked = entry.get(linked_category)
            linked = {key: item for key, item in linked.items() if isinstance(item, dict)} \
                if isinstance(linked, dict) else {}
            if not linked:
                continue
            records = [{'fields': [_id_field(key, linked[key].get('url')),
                                   {'name': 'Name', 'value': _joined(linked[key].get('name'))}]}
                       for key in sorted(linked)[:most]]
            shown = '' if len(linked) <= most else ', the first %d' % most
            responses.append({'paragraph': 'Associated %s (%d%s)' % (linked_category, len(linked), shown),
                              'records': records, 'render': 'table'})
        return {'source': _SOURCE, 'responses': responses}
    return _text('AttackMatrix has no entry `%s`.' % mitreid)


def _actoroverlap(actors):
    answer = _get('actoroverlap', {'actors': actors})
    names = {actor: _meta(answer.get(actor), 'name') for actor in actors}
    # AttackMatrix puts the TTPs all the actors share under each of them.
    common = _ttps(answer.get(actors[0]))
    unique = {}
    for actor in actors:
        try:
            unique[actor] = _ttps(_get('explore/Actors/%s' % actor))
        except Exception:
            log.exception("attackmatrix: the entry of %s could not be read", actor)
            unique[actor] = None
    unique = {actor: (None if ttps is None else {
        category: {key: item for key, item in linked.items() if key not in common.get(category, {})}
        for category, linked in ttps.items()}) for actor, ttps in unique.items()}
    preamble = 'The TTPs of %s, in common and of each alone:' % ', '.join('`%s`' % actor for actor in actors)
    return _overlap(preamble, names, common, unique, 'Actor-overlap-for-%s.png' % '-'.join(actors))


def _ttpoverlap(ttps):
    answer = _get('ttpoverlap', {'ttps': ttps})
    found = {actor: entry for actor, entry in answer.items() if isinstance(entry, dict)}
    asked = ', '.join('`%s`' % ttp for ttp in ttps)
    if not found:
        return _text('AttackMatrix knows no actor with all of %s.' % asked)
    if len(found) > settings.MAXRESULTS:
        return _text('%d actors have all of %s, more than the %d this compares: add TTPs, or more specific '
                     'ones. They are: %s.' % (len(found), asked, settings.MAXRESULTS,
                                              ', '.join('`%s`' % _plain(actor, 32) for actor in sorted(found))))
    actors = {actor: _meta(found[actor], 'name') for actor in sorted(found)}
    linked = {actor: _ttps(found[actor]) for actor in actors}
    # In common: in the same category of every actor. A category one actor lacks has nothing in common.
    common = {}
    for category in CATEGORIES:
        shared = set.intersection(*(set(linked[actor].get(category, {})) for actor in actors))
        if shared:
            first = linked[next(iter(actors))][category]
            common[category] = {key: first[key] for key in shared}
    unique = {actor: {category: {key: item for key, item in items.items()
                                 if key not in common.get(category, {})}
                      for category, items in linked[actor].items()} for actor in actors}
    preamble = '%d actor(s) have all of %s; their TTPs in common and of each alone:' % (len(actors), asked)
    return _overlap(preamble, actors, common, unique, 'TTP-overlap-for-%s.png' % '-'.join(ttps))


def _findactor(ttps):
    answer = _get('findactor', {'ttps': ttps})
    matches = [match for key, match in answer.items() if key != 'count' and isinstance(match, dict)]
    asked = ', '.join('`%s`' % ttp for ttp in ttps)
    if not matches:
        return _text('AttackMatrix knows no actor with enough of %s.' % asked)
    most = _max_rows()

    def share(match, of, coverage):
        return '%s/%s (%s)' % (match.get('num_matching_ttps'), match.get(of), match.get(coverage))
    records = [{'fields': [
        {'name': 'MITRE ID', 'value': match.get('id')},
        {'name': 'Name', 'value': match.get('name')},
        {'name': 'Matching TTPs', 'value': ', '.join(str(ttp) for ttp in match.get('matching_ttps') or ())},
        {'name': 'Of those asked', 'value': share(match, 'num_given_ttps', 'matching_coverage')},
        {'name': 'Of the actor\'s', 'value': share(match, 'num_known_ttps', 'total_coverage')},
    ]} for match in matches[:most]]
    shown = '' if len(matches) <= most else '; the first %d' % most
    return {'source': _SOURCE, 'responses': [{
        'preamble': '%d actor(s) have some of %s%s, the most first:' % (len(matches), asked, shown),
        'records': records, 'render': 'table'}]}


def process(command, channel, username, params, files, conn):
    querytype = params[0].strip().lower() if params else ''
    if querytype not in QUERYTYPES:
        return _text(_USAGE)
    words = [word for word in params[1:] if word.strip()]
    try:
        if querytype in ('matrices', 'config'):
            return _matrices()
        if querytype == 'search':
            if len(' '.join(words)) < 4:
                return _text('Please give at least four characters to search AttackMatrix for.')
            return _search(words)
        ids = _ids(words)
        if ids is None:
            return _text('Please give MITRE ATT&CK IDs (`T1566`, `G0007`, `S0002`) after `%s`.' % querytype)
        if querytype == 'mitre':
            return _mitre(ids[0])
        if querytype == 'findactor' and len(ids) < 3:
            return _text('Please give at least three TTPs to find the actors that have them.')
        if len(ids) < 2:
            return _text('Please give at least two %s to compare.' % ('actors' if querytype == 'actoroverlap' else 'TTPs'))
        if querytype == 'actoroverlap':
            return _actoroverlap(ids)
        if querytype == 'ttpoverlap':
            return _ttpoverlap(ids)
        return _findactor(ids)
    except _Refused as refused:
        return _text('AttackMatrix: `%s`' % _plain(refused, 200))
    except Exception:
        log.exception("attackmatrix module error")
        return _text(_FAILED)
