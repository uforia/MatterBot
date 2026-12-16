#!/usr/bin/env python3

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


def _record(event, value):
    matched = [a for a in _attributes(event) if value.lower() in str(a.get('value', '')).lower()]
    types = [' and '.join(str(a.get('type', '')).split('|')) for a in matched]
    comments = [str(a.get('comment', '')).replace('http', 'hxxp') for a in matched]
    tags = [tag.get('name', '') for tag in event.get('Tag') or [] if isinstance(tag, dict)]
    return {'fields': [
        {'name': 'Date', 'value': _when(event)},
        {'name': 'Event', 'value': _event_link(event), 'stixtype': 'x-mb:markdown'},
        {'name': 'Name', 'value': str(event.get('info', ''))},
        {'name': 'Category', 'value': _joined(a.get('category', '') for a in matched)},
        {'name': 'IoC Type', 'value': _joined(types)},
        {'name': 'Comment', 'value': _joined(comments)},
        {'name': 'Tags', 'value': _joined(tags)},
    ]}, bool(matched)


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
        shown_events = [_record(event, value) for event in events[:limit]]
        if len(events) > limit:
            preamble = f"MISP search for {shown}: {len(events)} events, the newest {limit}:"
        else:
            preamble = f"MISP search for {shown}: {len(events)} event(s):"
        section = {'preamble': preamble, 'render': 'table', 'records': [record for record, _ in shown_events]}
        notes = []
        if len(events) > limit:
            notes.append('_Your MISP instance has the rest._')
        if not all(matched for _, matched in shown_events):
            notes.append('_An event without a Category, IoC Type or Comment may hold the value as an inherited or related attribute._')
        if notes:
            section['raw_markdown'] = '\n'.join(notes)
        return {'source': 'MISP', 'responses': [section]}
    except Exception:
        log.exception("misp module error")
        return {'messages': [{'text': 'The MISP lookup failed; see the bot log for details.'}]}
