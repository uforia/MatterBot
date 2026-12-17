#!/usr/bin/env python3
"""What the reply shows.

One record read from the API's page (no JSON); a label of the page is a field's
name only when it is words, else it is data under Other; the addresses of the
documentation and the sample stay data, not links.
"""

import re
import requests
from html.parser import HTMLParser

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

# Windows API identifiers are alnum + underscore, max ~64 chars in practice.
# Reject anything outside that class (it can't be a real API name).
API_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{1,63}$')


def _normalize_api(raw):
    if not raw:
        return None
    q = raw.strip()
    # Allow trailing variant suffix (A/W) — MalAPI usually keys by the bare
    # name though, so we don't strip them automatically; users can pass
    # CreateFileW or CreateFile and either may hit.
    return q if API_RE.match(q) else None


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


class _Page(HTMLParser):
    """What a malapi.io API page says, read from its <main>.

    The site has no JSON to ask for. The page is small and regular:

        <p class="dim"><a href="/apis">APIs</a> / Kernel32.dll</p>      the library
        <h1 class="mono">CreateRemoteThread</h1>                        the name
        <p ...><span class="tag">Injection</span></p>                   a tag per technique
        <p>CreateRemoteThread is used to ...</p>                        the description
        <dl class="facts"><dt>Reference</dt><dd><a href="...">...</a></dd> ...</dl>
    """

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.name = self.library = self.description = None
        self.techniques, self.facts = [], []
        self._main = False
        self._capture = None      # what the text being read is: crumb, name, para, tag, dt, dd
        self._text = []
        self._label = self._href = None
        self._in_link, self._link_text = False, []
        self._para_has_tag = False

    def _begin(self, kind):
        self._capture, self._text = kind, []

    def _end(self):
        text = ' '.join(''.join(self._text).split())
        self._capture, self._text = None, []
        return text

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        classes = (attrs.get('class') or '').split()
        if tag == 'main':
            self._main = True
        elif not self._main:
            return
        elif tag == 'h1':
            self._begin('name')
        elif tag == 'p' and 'dim' in classes:
            self._begin('crumb')
        elif tag == 'p' and not classes:
            self._begin('para')
            self._para_has_tag = False
        elif tag == 'span' and 'tag' in classes:
            self._para_has_tag = True
            self._begin('tag')
        elif tag == 'dt':
            self._begin('dt')
        elif tag == 'dd':
            self._begin('dd')
            self._href, self._link_text = None, []
        elif tag == 'a' and self._capture == 'dd' and self._href is None:
            self._href, self._in_link = attrs.get('href'), True

    def handle_data(self, data):
        if self._capture:
            self._text.append(data)
            if self._in_link:
                self._link_text.append(data)

    def handle_endtag(self, tag):
        if tag == 'main':
            self._main = False
        elif tag == 'a':
            self._in_link = False
        elif tag == 'h1' and self._capture == 'name':
            self.name = self._end() or None
        elif tag == 'span' and self._capture == 'tag':
            technique = self._end()
            if technique:
                self.techniques.append(technique)
        elif tag == 'p' and self._capture == 'crumb':
            # "APIs / Kernel32.dll"
            self.library = self._end().rpartition('/')[2].strip() or None
        elif tag == 'p' and self._capture == 'para':
            text = self._end()
            if text and not self._para_has_tag and self.description is None:
                self.description = text
        elif tag == 'p':
            self._capture = None    # the paragraph of tags, after its last tag
        elif tag == 'dt' and self._capture == 'dt':
            self._label = self._end()
        elif tag == 'dd' and self._capture == 'dd':
            text = self._end()
            if self._label:
                # A value that is nothing but a link ("Microsoft documentation") is
                # shown as its address; "mr.d0x @mrd0x" stays as it reads.
                only_a_link = text == ' '.join(''.join(self._link_text).split())
                self.facts.append((self._label, self._href if only_a_link and _is_link(self._href) else text))
            self._label = None


def _is_link(value):
    return isinstance(value, str) and value.startswith(('https://', 'http://'))


_MARKDOWN = 'x-mb:markdown'
_LABEL_RE = re.compile(r'[A-Za-z][A-Za-z ]{0,40}')
# The page's own address, in a link only when it is a plain web address (the pattern is a setting).
_PAGE_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')


def _record(api, html, max_techniques, url):
    """The page as a structured result, or None when it is not laid out as expected."""
    page = _Page()
    try:
        page.feed(html)
        page.close()
    except Exception:
        log.exception("malapi page could not be read")
        return None
    if not page.name:
        return None

    fields = [{'name': 'API', 'value': page.name}]
    if page.library:
        fields.append({'name': 'Library', 'value': page.library})
    if page.techniques:
        shown = page.techniques[:max_techniques]
        more = len(page.techniques) - len(shown)
        fields.append({'name': 'Techniques', 'value': ', '.join(shown) + (f' and {more} more' if more else '')})
    if page.description:
        desc = page.description
        fields.append({'name': 'Description', 'value': desc if len(desc) <= 600 else desc[:599].rstrip() + '…'})
    for label, value in page.facts:
        if not value:
            continue
        # A field's name is the module's Markdown: the page's label is one only when it is words.
        if _LABEL_RE.fullmatch(label):
            fields.append({'name': label, 'value': value})
        else:
            fields.append({'name': 'Other', 'value': f"{label}: {value}"})
    if _PAGE_RE.fullmatch(url):
        fields.append({'name': 'MalAPI', 'value': f"[{api} on MalAPI]({url})", 'stixtype': _MARKDOWN})
    return {'source': 'MalAPI', 'responses': [{'preamble': f"MalAPI record for `{_cell(api)}`:", 'render': 'kv',
                                               'records': [{'fields': fields}]}]}


def process(command, channel, username, params, files, conn):
    if not params:
        return {'messages': [{'text': "Usage: `@malapi <Windows API name>` (e.g. `@malapi VirtualAllocEx`)."}]}

    api = _normalize_api(params[0])
    if not api:
        return {'messages': [{'text': f"MalAPI: `{_cell(params[0])}` is not a valid Windows API identifier."}]}

    cfg = getattr(settings, 'APIURL', {}).get('malapi', {})
    url_pattern = cfg.get('url_pattern') or 'https://malapi.io/winapi/{api}'
    max_techniques = int(getattr(settings, 'MAX_TECHNIQUES', 12))

    url = url_pattern.replace('{api}', requests.utils.quote(api, safe=''))

    try:
        resp = requests.get(
            url,
            headers={
                'Accept': 'text/html',
                'User-Agent': 'MatterBot MalAPI module',
            },
            allow_redirects=True,
            timeout=(10, 30),
        )
    except requests.RequestException:
        log.exception("malapi request failed")
        return {'messages': [{'text': 'The MalAPI lookup failed; see the bot log for details.'}]}

    if resp.status_code == 404:
        return {'messages': [{'text': f"MalAPI: `{_cell(api)}` is not tracked on malapi.io."}]}
    if resp.status_code != 200:
        return {'messages': [{'text': f"MalAPI returned HTTP {resp.status_code}."}]}

    result = _record(api, resp.text, max_techniques, url)
    if not result:
        return {'messages': [{'text': f"MalAPI: the page for `{_cell(api)}` is not laid out as this module expects. "
                                      "The site may have changed."}]}
    return result
