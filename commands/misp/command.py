#!/usr/bin/env python3
"""What the reply shows.

Each event as a section of its own, so a card shows it as an attachment of
fields: the event's ID as a link to it on the instance (`x-mb:markdown`), the
TLP and other tags apart, and galaxy tags in a group under the galaxy's name,
ATT&CK techniques as `T<id> <name>`.
"""

from commands import cmdutils
import datetime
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


def _cell(value):
    """Text the module writes into its own Markdown: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _when(event):
    value = event.get('timestamp')
    if isinstance(value, bool) or not str(value).strip().isdigit():
        return ''
    try:
        return datetime.datetime.fromtimestamp(int(value), datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    except (OverflowError, OSError, ValueError):
        return ''


def _attributes(event):
    """The event's own attributes, or those of its objects when it has none."""
    attributes = [item for item in event.get('Attribute') or [] if isinstance(item, dict)]
    if not attributes:
        for item in event.get('Object') or []:
            if isinstance(item, dict):
                attributes.extend(a for a in item.get('Attribute') or [] if isinstance(a, dict))
    return attributes


def _joined(values):
    return ', '.join(sorted({str(value) for value in values if str(value).strip()}, key=str.lower))


def _event_link(event):
    """The event's ID as a link to it on the instance, for a numeric ID and an instance URL that is one."""
    base = str(settings.APIURL).rstrip('/')
    ident = str(event.get('id', ''))
    if re.fullmatch(r'\d+', ident) and re.fullmatch(r'https?://[^\s()<>`|\[\]]+', base):
        return f"[{ident}]({base}/events/view/{ident})"
    return '-'


# A galaxy tag, `misp-galaxy:<galaxy>="<cluster>"`: shown under the galaxy's name, without the tag's syntax.
_GALAXY_RE = re.compile(r'misp-galaxy:([a-z0-9-]{1,64})="(.*)"')
# An ATT&CK technique's cluster, `<name> - T<id>`: shown as `T<id> <name>`, so the IDs sort and lead.
_TECHNIQUE_RE = re.compile(r'(.+?) - (T\d{4}(?:\.\d{3})?)')
_GALAXY_NAMES = {'mitre-attack-pattern': 'ATT&CK Techniques'}


def _tags(event):
    """The event's tags as (TLP levels, other tags, {galaxy name: its clusters})."""
    tlp, other, galaxies = [], [], {}
    for tag in event.get('Tag') or []:
        name = tag.get('name') if isinstance(tag, dict) else None
        if not isinstance(name, str) or not name.strip():
            continue
        name = name.strip()
        galaxy = _GALAXY_RE.fullmatch(name)
        if galaxy:
            kind, cluster = galaxy.groups()
            technique = _TECHNIQUE_RE.fullmatch(cluster) if kind == 'mitre-attack-pattern' else None
            if technique:
                cluster = f"{technique.group(2)} {technique.group(1)}"
            # The galaxy's name is checked by the pattern: lower-case letters, digits and dashes.
            title = _GALAXY_NAMES.get(kind) or ' '.join(part.capitalize() for part in kind.split('-') if part)
            galaxies.setdefault(title, []).append(cluster)
        elif name.lower().startswith('tlp:'):
            tlp.append(name[4:])
        else:
            other.append(name)
    return tlp, other, galaxies


def _section(event, value):
    """One event as a card section of its own, and whether it holds the value as an attribute."""
    matched = [a for a in _attributes(event) if value.lower() in str(a.get('value', '')).lower()]
    types = [' and '.join(str(a.get('type', '')).split('|')) for a in matched]
    comments = _joined(str(a.get('comment', '')).replace('http', 'hxxp') for a in matched)
    tlp, other, galaxies = _tags(event)
    fields = [
        {'name': 'Event', 'value': _event_link(event), 'stixtype': 'x-mb:markdown'},
        {'name': 'Date', 'value': _when(event) or '-'},
        {'name': 'Name', 'value': str(event.get('info', '')) or '-'},
        {'name': 'Category', 'value': _joined(a.get('category', '') for a in matched) or '-'},
        {'name': 'IoC Type', 'value': _joined(types) or '-'},
    ]
    if comments:
        fields.append({'name': 'Comment', 'value': comments})
    if tlp:
        fields.append({'name': 'TLP', 'value': _joined(tlp)})
    if other:
        fields.append({'name': 'Tags', 'value': _joined(other)})
    for title, clusters in galaxies.items():
        fields.append({'name': title, 'value': _joined(clusters), 'group': 'Galaxies'})
    return {'render': 'kv', 'records': [{'fields': fields}]}, bool(matched)


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.CIDR, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': 'At least ask me something, %s!' % (username,)}]}
    # The placeholder from defaults.py is not a key: say so and send nothing.
    if not settings.APIKEY or str(settings.APIKEY).startswith('<'):
        return {'messages': [{'text': 'MISP is not configured. Set `APIKEY` in `settings.py`.'}]}
    value = ' '.join(str(param) for param in params).replace('[', '').replace(']', '').replace('hxxp', 'http')
    shown = f"`{_cell(value)}`"
    try:
        headers = {
            "Accept": settings.CONTENTTYPE,
            "Content-Type": settings.CONTENTTYPE,
            "Authorization": "%s" % (settings.APIKEY,),
        }
        data = {
            "returnformat": "json",
            "enforceWarninglist": "1",
            "searchAll": "1",
            "quickfilter": "1",
            "order": "Event.publish_timestamp desc",
            "value": value,
        }
        with requests.post(settings.APIENDPOINT, json=data, headers=headers, timeout=(10, 30)) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                return {'messages': [{'text': f"MISP sent no JSON for {shown} (HTTP {status})."}]}
        results = answer.get('response') if isinstance(answer, dict) else None
        if not isinstance(results, list):
            if isinstance(answer, dict) and 'message' in answer:
                return {'messages': [{'text': f"The MISP API returned an unexpected response `{_cell(answer['message'])}`."}]}
            return {'messages': [{'text': f"MISP sent no list of events for {shown} (HTTP {status})."}]}
        events = [result['Event'] for result in results if isinstance(result, dict) and isinstance(result.get('Event'), dict)]
        if not events:
            return {'messages': []}
        limit = max(1, int(settings.MAXHITS))
        shown_events = [_section(event, value) for event in events[:limit]]
        if len(events) > limit:
            preamble = f"MISP search for {shown}: {len(events)} events, the newest {limit}:"
        else:
            preamble = f"MISP search for {shown}: {len(events)} event(s):"
        sections = [{'preamble': preamble}] + [section for section, _ in shown_events]
        notes = []
        if len(events) > limit:
            notes.append('_Your MISP instance has the rest._')
        if not all(matched for _, matched in shown_events):
            notes.append('_An event without a Category or IoC Type may hold the value as an inherited or related attribute._')
        if notes:
            sections[-1]['raw_markdown'] = '\n'.join(notes)
        return {'source': 'MISP', 'responses': sections}
    except Exception:
        log.exception("misp module error")
        return {'messages': [{'text': 'The MISP lookup failed; see the bot log for details.'}]}
