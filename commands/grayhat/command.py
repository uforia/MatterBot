#!/usr/bin/env python3
"""What the reply shows.

The newest file of each bucket as a table, newest first (at most
`MAX_BUCKETS`); every file attached as CSV.
"""

import csv
import io
import requests
from datetime import datetime, timezone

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

# A spreadsheet runs a cell that starts with one of these as a formula.
_FORMULA = ('=', '+', '-', '@', '\t', '\r')


def _cell(value):
    """Text the module writes into its own Markdown: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _stamp(value):
    """A POSIX time as Grayhat Warfare sends it, a number or digits as text; None otherwise."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value)
    return None


def _when(value):
    stamp = _stamp(value)
    if stamp is None:
        return ''
    try:
        return datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (OverflowError, OSError, ValueError):
        return ''


def _csv_cell(value):
    """A cell a spreadsheet shows as text: one that could start a formula gets a quote in front."""
    text = '' if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA) else text


def _csv(found):
    """Every file found, oldest first, a column for each key the answer has."""
    columns = []
    for item in found:
        columns.extend(key for key in item if key not in columns)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([_csv_cell(column) for column in columns])
    for item in sorted(found, key=lambda item: _stamp(item.get('lastModified')) or 0):
        writer.writerow([_csv_cell(item.get(column, '')) for column in columns])
    return output.getvalue().encode('utf-8')


def _newest_per_bucket(found):
    """The newest file of each bucket, newest first."""
    newest = {}
    for item in found:
        bucket = str(item.get('bucket') or '')
        if bucket not in newest or (_stamp(item.get('lastModified')) or 0) > (_stamp(newest[bucket].get('lastModified')) or 0):
            newest[bucket] = item
    return sorted(newest.values(), key=lambda item: _stamp(item.get('lastModified')) or 0, reverse=True)


def _failed(status, shown):
    if status == 429:
        return "Grayhat Warfare: rate-limited (HTTP 429)."
    if status in (401, 403):
        return f"Grayhat Warfare refused the key (HTTP {status})."
    if status == 400:
        return f"Grayhat Warfare refused the search for {shown} (HTTP 400)."
    return f"Grayhat Warfare answered HTTP {status} to the search for {shown}."


def process(command, channel, username, params, files, conn,):
    if not params:
        return {'messages': [{'text': "No parameters provided."}]}
    # The placeholder from defaults.py is not a key: say so and send nothing.
    key = settings.APIURL['grayhat'].get('key')
    if not key or str(key).startswith('<'):
        return {'messages': [{'text': 'GrayHatWarfare is not configured. Set `key` in `settings.py` (https://grayhatwarfare.com/).'}]}
    keywords = ' '.join(str(param) for param in params)
    shown = f"`{_cell(keywords)}`"
    try:
        headers = {
            'Content-Type': settings.CONTENTTYPE,
            'Authorization': f"Bearer {key}",
            'User-Agent': 'MatterBot integration for grayhat v1.0',
        }
        # The keywords as a parameter: in the URL itself an & or a # would end them.
        with requests.get(f"{settings.APIURL['grayhat']['url']}files", params={'keywords': keywords},
                          headers=headers, timeout=(10, 30)) as response:
            status = response.status_code
            try:
                answer = response.json()
            except ValueError:
                answer = None
        if status != 200:
            return {'messages': [{'text': _failed(status, shown)}]}
        found = answer.get('files') if isinstance(answer, dict) else None
        if not isinstance(found, list):
            return {'messages': [{'text': f"Grayhat Warfare sent no list of files for {shown}."}]}
        found = [item for item in found if isinstance(item, dict)]
        if not found:
            return {'messages': [{'text': f"Grayhat Warfare has no public files for {shown}."}]}
        buckets = _newest_per_bucket(found)
        limit = max(1, int(getattr(settings, 'MAX_BUCKETS', 25)))
        if len(buckets) > limit:
            preamble = f"Grayhat Warfare: {len(buckets)} buckets with public files for {shown}, the newest {limit} and their newest file:"
        else:
            preamble = f"Grayhat Warfare: {len(buckets)} bucket(s) with public files for {shown}, and the newest file of each:"
        section = {'preamble': preamble, 'render': 'table', 'records': [{'fields': [
            {'name': 'Bucket', 'value': item.get('bucket') or ''},
            {'name': 'File', 'value': item.get('fullPath') or ''},
            {'name': 'Cloud', 'value': item.get('type') or ''},
            {'name': 'Size (bytes)', 'value': item.get('size', '')},
            {'name': 'Last Modified', 'value': _when(item.get('lastModified'))},
        ]} for item in buckets[:limit]]}
        notes = [f"_…and {len(buckets) - limit} more buckets._"] if len(buckets) > limit else []
        notes.append(f"_The attached CSV lists every file found: {len(found)}._")
        section['raw_markdown'] = '\n'.join(notes)
        name = f"grayhat_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.csv"
        return {'source': 'Grayhat Warfare', 'responses': [section], 'uploads': [{'filename': name, 'bytes': _csv(found)}]}
    except Exception:
        log.exception("grayhat module error")
        return {'messages': [{'text': 'The Grayhat Warfare lookup failed; see the bot log for details.'}]}
