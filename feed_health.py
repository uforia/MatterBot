#!/usr/bin/env python3
"""Does every feed still answer, and with a feed?

`feed_audit.py` checks that a feed module can be loaded. This asks the other
question: is the address in its `defaults.py` still good. It fetches every
`URL` and `URLS` once and says, per address:

  dark     no answer, an error status, or an answer that is not a feed
  refused  HTTP 401, 403 or 429: the site turned this client away. It may
           answer the bot's own host, so read it as "look", not as "gone".
  empty    a feed with no entries
  stale    a feed whose newest entry is older than --stale-days
  moved    a good feed, reached through a redirect to another host
  ok

matterfeed itself cannot tell most of these apart from a quiet feed: a blog
that answers 200 with entries from four years ago is a successful run.

    python3 feed_health.py                  # every module, problems only
    python3 feed_health.py --all            # also the addresses that are fine
    python3 feed_health.py --only certeu,sophos
    python3 feed_health.py --json health.json --check

  --check        exit 1 when an address is dark (for a scheduled job)
  --stale-days N the age that makes a feed stale (default 180)
  --agent S      the user agent to send (default: the one the modules send)

It goes over the network, to third parties, about 240 requests. It is not part
of the test run. Nothing of a module is executed: the addresses are read from
`defaults.py` as text, so a `settings.py` of your own is not looked at.

Standard library only. That costs one thing: an answer compressed with
anything but gzip or deflate cannot be read here, and is reported as such.
"""

import argparse
import ast
import concurrent.futures
import datetime
import email.utils
import gzip
import json
import re
import sys
import urllib.error
import urllib.request
import zlib
from pathlib import Path

AGENT = 'MatterBot RSS Automation 1.0'
SETTINGS = ('URL', 'URLS')
MAX_BYTES = 20 * 1024 * 1024
# In the order a report lists them.
STATES = ('dark', 'refused', 'empty', 'stale', 'moved', 'ok')

_ENTRY_RX = re.compile(rb'<(?:item|entry)[\s>]')
_DATE_RX = re.compile(rb'<(?:pubDate|updated|published|dc:date|date)[^>]*>\s*(?:<!\[CDATA\[)?\s*([^<\]]+)')


def addresses(root='modules'):
    """[(module, address)] for every URL and URLS a feed module's defaults.py names.

    Read from the file's text: a module's defaults are not run. A placeholder
    such as `https://<your-instance-here>` is left out.
    """
    found = []
    for folder in sorted(Path(root).iterdir()):
        defaults = folder / 'defaults.py'
        if not (folder / 'feed.py').is_file() or not defaults.is_file():
            continue
        try:
            tree = ast.parse(defaults.read_text(encoding='utf-8', errors='replace'))
        except SyntaxError:
            continue
        for node in tree.body:
            if not isinstance(node, ast.Assign):
                continue
            if not any(isinstance(target, ast.Name) and target.id in SETTINGS for target in node.targets):
                continue
            for value in ast.walk(node.value):
                if (isinstance(value, ast.Constant) and isinstance(value.value, str)
                        and value.value.startswith(('http://', 'https://')) and '<' not in value.value):
                    found.append((folder.name, value.value))
    return found


def decode(raw, encoding=''):
    """The body as sent, uncompressed. None when it is compressed in a way that cannot be read here."""
    encoding = (encoding or '').strip().lower()
    try:
        if encoding == 'gzip' or raw[:2] == b'\x1f\x8b':
            return gzip.decompress(raw)
        if encoding == 'deflate':
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
    except (OSError, EOFError, zlib.error):
        return None
    if encoding and encoding != 'identity':
        return None
    return raw


def _when(raw):
    text = raw.decode('utf-8', 'replace').strip()
    try:
        moment = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError):
        try:
            moment = datetime.datetime.fromisoformat(text.replace('Z', '+00:00'))
        except ValueError:
            return None
    return moment if moment.tzinfo else moment.replace(tzinfo=datetime.timezone.utc)


def inspect(body):
    """(kind, entries, newest) of an answer's body.

    kind is 'feed', 'json', 'html', 'empty' or 'other'. newest is the latest
    date of an entry, or None. Only the entries are read for it: a feed's own
    "last built" date is the moment of the request on many sites, and would
    make every abandoned feed look fresh.
    """
    head = body[:2000].lstrip(b'\xef\xbb\xbf \t\r\n').lower()
    if not head:
        return 'empty', 0, None
    parts = _ENTRY_RX.split(body)
    entries = len(parts) - 1
    if b'<rss' in head or b'<feed' in head or b'<rdf:rdf' in head or (head.startswith(b'<?xml') and entries):
        dates = [moment for moment in (_when(raw) for part in parts[1:] for raw in _DATE_RX.findall(part)) if moment]
        return 'feed', entries, max(dates) if dates else None
    if head.startswith((b'{', b'[')):
        try:
            json.loads(body)
            return 'json', 0, None
        except ValueError:
            return 'other', 0, None
    if b'<html' in head or b'<!doctype html' in head:
        return 'html', 0, None
    return 'other', 0, None


def _host(address):
    host = re.sub(r'^[a-z]+://', '', address.lower()).split('/')[0].split('@')[-1].split(':')[0]
    return host[4:] if host.startswith('www.') else host


def judge(address, status, final, body, now, stale_days=180, failure=''):
    """(state, reason) for one answer. `body` is None when it could not be read."""
    if failure:
        return 'dark', failure
    if status in (401, 403, 429):
        return 'refused', f'HTTP {status}'
    if status != 200:
        return 'dark', f'HTTP {status}'
    if body is None:
        return 'dark', 'the answer is compressed in a way this check cannot read'
    kind, entries, newest = inspect(body)
    moved = f'redirects to {final}' if final and _host(final) != _host(address) else ''
    if kind in ('html', 'empty', 'other'):
        what = {'html': 'a web page', 'empty': 'nothing', 'other': 'something that is neither a feed nor JSON'}[kind]
        return 'dark', f'answers with {what}, not a feed' + (f'; {moved}' if moved else '')
    if kind == 'feed':
        if not entries:
            return 'empty', 'a feed with no entries' + (f'; {moved}' if moved else '')
        if newest is not None and (now - newest).days > stale_days:
            return 'stale', f'newest entry {newest.date().isoformat()}, {(now - newest).days} days ago'
    if moved:
        return 'moved', moved
    return 'ok', f'{entries} entries' if kind == 'feed' else 'JSON'


def fetch(address, agent=AGENT, timeout=20):
    """(status, final address, body or None, failure). Never raises."""
    if not address.lower().startswith(('http://', 'https://')):
        return None, address, None, 'not an http or https address'
    request = urllib.request.Request(address, headers={
        'User-Agent': agent, 'Accept-Encoding': 'gzip, deflate',
        'Accept': 'application/rss+xml, application/atom+xml, application/xml;q=0.9, */*;q=0.8'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return response.status, response.geturl(), None, f'the answer is larger than {MAX_BYTES} bytes'
            return response.status, response.geturl(), decode(raw, response.headers.get('Content-Encoding')), ''
    except urllib.error.HTTPError as e:
        return e.code, e.geturl() or address, b'', ''
    except Exception as e:
        reason = getattr(e, 'reason', e)
        # The text can come from the far end; keep it short and on one line.
        text = ''.join(c if c.isprintable() else ' ' for c in f'{type(reason).__name__}: {reason}')
        return None, address, None, f'no answer ({text[:160]})'


def check(found, agent=AGENT, timeout=20, workers=16, stale_days=180, now=None):
    """One row per address: {'module', 'address', 'state', 'reason'}, in the order given."""
    now = now or datetime.datetime.now(datetime.timezone.utc)

    def one(item):
        module, address = item
        status, final, body, failure = fetch(address, agent, timeout)
        state, reason = judge(address, status, final, body, now, stale_days, failure)
        return {'module': module, 'address': address, 'state': state, 'reason': reason}

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, found))


def report(rows, everything=False):
    lines = []
    for state in STATES:
        chosen = [row for row in rows if row['state'] == state]
        if not chosen or (state == 'ok' and not everything):
            continue
        lines.append(f'{state} ({len(chosen)})')
        for row in chosen:
            lines.append(f"  {row['module']}: {row['address']}")
            lines.append(f"      {row['reason']}")
    counts = ', '.join(f"{sum(1 for row in rows if row['state'] == state)} {state}" for state in STATES)
    lines.append(f'feed_health: {len(rows)} addresses in {len({row["module"] for row in rows})} modules: {counts}.')
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Fetch every feed address once and say which are dark, empty, stale or moved.')
    parser.add_argument('--root', default='modules', help='modules directory (default: modules)')
    parser.add_argument('--only', default='', help='only these modules, comma separated')
    parser.add_argument('--all', action='store_true', help='also list the addresses that are fine')
    parser.add_argument('--stale-days', type=int, default=180, help='age of the newest entry that makes a feed stale (default 180)')
    parser.add_argument('--agent', default=AGENT, help='user agent to send')
    parser.add_argument('--timeout', type=int, default=20, help='seconds to wait for one address (default 20)')
    parser.add_argument('--workers', type=int, default=16, help='addresses fetched at once (default 16)')
    parser.add_argument('--json', default='', help='also write the rows to this file')
    parser.add_argument('--check', action='store_true', help='exit 1 when an address is dark')
    args = parser.parse_args(argv)

    found = addresses(args.root)
    only = {name.strip() for name in args.only.split(',') if name.strip()}
    if only:
        unknown = sorted(only - {module for module, _ in found})
        if unknown:
            print(f"feed_health: no address found for: {', '.join(unknown)}", file=sys.stderr)
        found = [item for item in found if item[0] in only]
    rows = check(found, args.agent, args.timeout, args.workers, args.stale_days)
    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=1) + '\n')
    print(report(rows, args.all))
    return 1 if args.check and any(row['state'] == 'dark' for row in rows) else 0


if __name__ == '__main__':
    sys.exit(main())
