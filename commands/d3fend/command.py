#!/usr/bin/env python3
"""What the reply shows.

One record for the technique, its links built from the validated ID; the
countermeasures as a table, by tactic in D3FEND's order, a row per
countermeasure with its artifacts merged; a link only for an ID and a name of
the D3FEND ontology.
"""

import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging

log = logging.getLogger('MatterBot')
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

# ATT&CK technique IDs: T<4 digits>, optionally with .<3 digits> sub-technique
# suffix. Case-insensitive accept, uppercase-normalised output.
ATTACK_RE = re.compile(r'^T(\d{4})(?:\.(\d{3}))?$', re.IGNORECASE)
_MARKDOWN = 'x-mb:markdown'
_SITE = 'https://d3fend.mitre.org/'
# A countermeasure's ID, and its name in D3FEND's ontology (the end of its IRI):
# D3-PHDURA, PerHostDownload-UploadRatioAnalysis. Each is in a link only when it is one.
_ID_RE = re.compile(r'D3-[A-Z0-9]+')
_TERM_RE = re.compile(r'[A-Za-z0-9-]+')
_ONTOLOGY = 'http://d3fend.mitre.org/ontologies/d3fend.owl#'
# D3FEND's tactics, in the order of its matrix.
_TACTICS = ('Model', 'Harden', 'Detect', 'Isolate', 'Deceive', 'Evict', 'Restore')


def _normalize_attack_id(raw):
    if not raw:
        return None
    m = ATTACK_RE.match(raw.strip())
    if not m:
        return None
    if m.group(2):
        return f"T{m.group(1)}.{m.group(2)}"
    return f"T{m.group(1)}"


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _text(messages):
    return {'messages': [{'text': messages}]}


def _value(row, name):
    """A value of one row of D3FEND's SPARQL answer: {"type": "literal", "value": "..."}."""
    cell = row.get(name) if isinstance(row, dict) else None
    value = cell.get('value') if isinstance(cell, dict) else None
    return value.strip() if isinstance(value, str) and value.strip() else None


def _countermeasures(rows):
    """{D3FEND ID: its name, tactic, IRI and artifacts}: the answer has a row per countermeasure and artifact."""
    found = {}
    for row in rows:
        ident = _value(row, 'def_tech_id')
        if not ident:
            continue    # a row for what the technique acts on, with no countermeasure
        entry = found.setdefault(ident, {'name': _value(row, 'def_tech_label'), 'tactic': _value(row, 'def_tactic_label'),
                                         'iri': _value(row, 'def_tech'), 'artifacts': set()})
        artifact = _value(row, 'def_artifact_label')
        if artifact:
            entry['artifacts'].add(' '.join(filter(None, (_value(row, 'def_artifact_rel_label'), artifact))))
    return found


def _order(item):
    ident, entry = item
    tactic = entry['tactic'] or ''
    return (_TACTICS.index(tactic) if tactic in _TACTICS else len(_TACTICS), tactic, ident)


def _row(ident, entry):
    iri = entry['iri'] or ''
    term = iri[len(_ONTOLOGY):] if iri.startswith(_ONTOLOGY) else ''
    link = _ID_RE.fullmatch(ident) and _TERM_RE.fullmatch(term)
    return {'fields': [
        {'name': 'ID', 'value': f"[{ident}]({_SITE}technique/d3f:{term}/)" if link else ident,
         **({'stixtype': _MARKDOWN} if link else {})},
        {'name': 'Countermeasure', 'value': entry['name'] or '-'},
        {'name': 'Tactic', 'value': entry['tactic'] or '-'},
        {'name': 'Artifacts', 'value': ', '.join(sorted(entry['artifacts'])) or '-'}]}


def _technique(attack_id, payload, count):
    """The technique's card: built from the validated ID, with its name from the answer."""
    description = payload.get('description')
    graph = description.get('@graph') if isinstance(description, dict) else None
    node = next((node for node in graph if isinstance(node, dict)), {}) if isinstance(graph, list) else {}
    name = node.get('rdfs:label')
    return [
        {'name': 'Technique', 'value': f"[{attack_id}](https://attack.mitre.org/techniques/{attack_id.replace('.', '/')}/)",
         'stixtype': _MARKDOWN},
        *([{'name': 'Name', 'value': name.strip()}] if isinstance(name, str) and name.strip() else []),
        {'name': 'Countermeasures', 'value': str(count)},
        {'name': 'D3FEND', 'value': f"[{attack_id} on D3FEND]({_SITE}offensive-technique/attack/{attack_id}/)",
         'stixtype': _MARKDOWN}]


def _result(attack_id, payload, limit):
    found = sorted(_countermeasures(payload['off_to_def']['results']['bindings']).items(), key=_order)
    head = {'preamble': f"D3FEND for ATT&CK technique `{_cell(attack_id)}`:", 'render': 'kv',
            'records': [{'fields': _technique(attack_id, payload, len(found))}]}
    if not found:
        head['raw_markdown'] = '_D3FEND maps no countermeasure to this technique._'
        return {'source': 'MITRE D3FEND', 'responses': [head]}
    shown = found[:limit]
    table = {'paragraph': 'Countermeasures, by tactic', 'render': 'table',
             'records': [_row(ident, entry) for ident, entry in shown]}
    if len(found) > len(shown):
        table['raw_markdown'] = f"_{len(shown)} of {len(found)} countermeasures are shown; D3FEND lists them all._"
    return {'source': 'MITRE D3FEND', 'responses': [head, table]}


def _bindings(payload):
    """Whether the answer has the list of rows the module reads."""
    off_to_def = payload.get('off_to_def') if isinstance(payload, dict) else None
    results = off_to_def.get('results') if isinstance(off_to_def, dict) else None
    return isinstance(results, dict) and isinstance(results.get('bindings'), list)


def process(command, channel, username, params, files, conn):
    if not params:
        return _text("Usage: `@d3fend <ATT&CK technique ID>` (e.g. `@d3fend T1055`).")

    attack_id = _normalize_attack_id(params[0])
    if not attack_id:
        return _text(f"D3FEND: `{_cell(params[0])}` is not a valid ATT&CK technique ID (expected `T<NNNN>` or `T<NNNN>.<NNN>`).")

    cfg = getattr(settings, 'APIURL', {}).get('d3fend', {})
    base = (cfg.get('url') or '').rstrip('/') + '/'
    limit = max(1, int(getattr(settings, 'MAX_COUNTERS', 15)))
    url = base + 'offensive-technique/attack/' + attack_id + '.json'
    try:
        resp = requests.get(url, headers={'Accept': 'application/json', 'User-Agent': 'MatterBot MITRE D3FEND module'},
                            allow_redirects=True, timeout=(10, 30))
    except requests.RequestException:
        log.exception("d3fend request failed")
        return _text('The D3FEND lookup failed; see the bot log for details.')

    # D3FEND answers 404 for an ID that is no ATT&CK technique; a technique without countermeasures has an empty list.
    if resp.status_code == 404:
        return _text(f"D3FEND has no ATT&CK technique `{_cell(attack_id)}`.")
    if resp.status_code != 200:
        return _text(f"D3FEND answered HTTP {resp.status_code} for `{_cell(attack_id)}`.")
    try:
        payload = resp.json()
    except ValueError:
        log.warning(f"d3fend: the answer for {attack_id} is not JSON")
        return _text(f"D3FEND sent an answer for `{_cell(attack_id)}` that is not JSON.")
    if not _bindings(payload):
        log.warning(f"d3fend: the answer for {attack_id} has no off_to_def.results.bindings list")
        return _text(f"D3FEND sent no list of countermeasures for `{_cell(attack_id)}`. Its API may have changed.")
    try:
        return _result(attack_id, payload, limit)
    except Exception:
        log.exception("d3fend: the answer could not be read")
        return _text('The D3FEND lookup failed; see the bot log for details.')
