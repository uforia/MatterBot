#!/usr/bin/env python3
"""What the reply shows.

`create`: NVD's record of the CVE written to a new Wiki.js page (the
operator's advisory template: description, date, CVSS score, chance and
impact, vector, vulnerable products and references), then a record of the
page: the CVE, a link to the page, the CVSS score, and how many products and
references it lists. `pdf`: the CVE's Wiki.js page as a PDF in the operator's
HTML templates, as an upload. Wiki.js's or NVD's refusal is said in one line.
"""

import ast
import datetime
import json
import logging
import re

import pypandoc
import requests
import weasyprint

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

_SOURCE = 'Early Warning / Advisory'
_FAILED = 'The EWA command failed; see the bot log for details.'
_USAGE = ('Please choose to `create` a Wiki.js page for a CVE, or to make a `pdf` of one, '
          'such as `@ewa create CVE-2023-20855`.')
_CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}')
_LINK_RE = re.compile(r'https?://[^\s()\[\]<>`|]+')
_STRIP_RE = re.compile('[`|\n\r\'"]')
_MARKDOWN = 'x-mb:markdown'
_MODULEDIR = Path(__file__).resolve().parent
# Wiki.js's locale and folder for the pages this module makes.
_LOCALE = 'en'
_FOLDER = 'home'
# Wiki.js keeps a page's description in a varchar(255) column.
_DESCRIPTION_CHARS = 255
# The CVSS versions NVD may give, newest first.
_CVSS = (('cvssMetricV40', 'v4.0'), ('cvssMetricV31', 'v3.1'), ('cvssMetricV30', 'v3.0'), ('cvssMetricV2', 'v2'))
# The highest exploitability and impact sub-scores of each version: chance and impact are read on a 0-10 scale,
# which only v2's sub-scores use; v3's are scaled up to it. v4.0 has no sub-scores.
_SUBSCORE_MAX = {'v3.1': (3.9, 6.0), 'v3.0': (3.9, 6.0), 'v2': (10.0, 10.0)}
_TOC_ENTRY = ('<div class="entry"><div class="left"><a href="#%s" class="toctext"></a></div>'
              '<div class="right"><a href="#%s" class="tocpagenr"></a></div></div><br />\n')
# GraphQL documents: what the module sends Wiki.js; its data travels as variables only.
_CREATE = """
mutation Page(
    $content: String!, $description: String!, $editor: String!, $isPublished: Boolean!, $isPrivate: Boolean!,
    $locale: String!, $path: String!, $tags: [String]!, $title: String!
) {
    pages {
        create(
            content: $content, description: $description, editor: $editor, isPublished: $isPublished,
            isPrivate: $isPrivate, locale: $locale, path: $path, tags: $tags, title: $title
        ) {
            responseResult { succeeded, errorCode, slug, message }
            page { id, path, title }
        }
    }
}
"""
_PAGES = """
query Pages {
    pages {
        list(orderBy: TITLE) { id, title }
    }
}
"""
_SINGLE = """
query Page($id: Int!) {
    pages {
        single(id: $id) { content }
    }
}
"""


class _Refused(Exception):
    """A service did not do what was asked; the message says why, for the channel."""


def _text(text):
    return {'messages': [{'text': text}]}


def _plain(value, limit=60):
    """A value as text for the module's own messages: printable, no backtick, pipe or quote."""
    text = ''.join(c for c in str(value) if c.isprintable())
    text = _STRIP_RE.sub(' ', text).strip()
    return text[:limit] + ('[...]' if len(text) > limit else '')


def _cell(value):
    """A value in a Markdown table cell of the wiki page: one line, its pipes escaped."""
    return ' '.join(str(value).split()).replace('|', '\\|')


def _wiki():
    """(the Wiki.js address, its API token), or None while either is the placeholder."""
    config = getattr(settings, 'APIURL', {}).get('ewa') or {}
    url, token = config.get('url'), config.get('token')
    for value in (url, token):
        if not isinstance(value, str) or not value or value.startswith('<'):
            return None
    return url.rstrip('/'), token


def _graphql(wiki, document, variables=None):
    """The `data` of Wiki.js's answer to a GraphQL document; _Refused when it answers with errors."""
    url, token = wiki
    payload = {'query': document.strip()}
    if variables is not None:
        payload['variables'] = variables
    headers = {'Authorization': 'Bearer %s' % token, 'Content-Type': settings.CONTENTTYPE}
    with requests.post(url + '/graphql', headers=headers, data=json.dumps(payload), timeout=(10, 30),
                       allow_redirects=False) as response:
        status = response.status_code
        try:
            answer = response.json()
        except ValueError:
            answer = None
    errors = answer.get('errors') if isinstance(answer, dict) else None
    if isinstance(errors, list) and errors:
        first = errors[0].get('message') if isinstance(errors[0], dict) else errors[0]
        message = _plain(first, 160)
        raise _Refused(f"Wiki.js refused the request: `{message}`.")
    if status != 200:
        raise _Refused(f"Wiki.js answered HTTP {int(status)}.")
    if not isinstance(answer, dict) or not isinstance(answer.get('data'), dict):
        raise _Refused('Wiki.js answered without data.')
    return answer['data']


def _pick(data, *keys):
    """data[keys[0]][keys[1]]...; None where a level is missing or not a dict."""
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data


# --- create: NVD's record of the CVE as a Wiki.js page -------------------------

def _nvd(cve):
    """NVD's record of the CVE, or None when NVD has none; _Refused when NVD does not answer."""
    url = (_pick(settings.APIURL, 'nvd', 'url') or '')
    with requests.get(url + cve, timeout=(10, 30)) as response:
        if response.status_code != 200:
            raise _Refused(f"NVD answered HTTP {int(response.status_code)}"
                           + (' (it limits requests without an API key)' if response.status_code in (403, 429) else '')
                           + '.')
        answer = response.json()
    vulnerabilities = answer.get('vulnerabilities') if isinstance(answer, dict) else None
    if not isinstance(vulnerabilities, list):
        raise _Refused('NVD gave an answer this module does not know.')
    for entry in vulnerabilities:
        record = entry.get('cve') if isinstance(entry, dict) else None
        if isinstance(record, dict) and record.get('id') == cve:
            return record
    return None


def _description(record):
    """The English description, else the first."""
    descriptions = [d for d in record.get('descriptions') or () if isinstance(d, dict) and d.get('value')]
    english = [d for d in descriptions if d.get('lang') == 'en']
    return str((english or descriptions or [{'value': ''}])[0]['value'])


def _summary(text):
    """The description as Wiki.js can keep it: at most _DESCRIPTION_CHARS characters."""
    return text if len(text) <= _DESCRIPTION_CHARS else text[:_DESCRIPTION_CHARS - 1].rstrip() + '…'


def _cvss(record):
    """(version, score, severity, vector, exploitability, impact) of the newest CVSS version, NVD's own first."""
    metrics = record.get('metrics') if isinstance(record.get('metrics'), dict) else {}
    for key, label in _CVSS:
        bucket = [m for m in metrics.get(key) or () if isinstance(m, dict) and isinstance(m.get('cvssData'), dict)]
        if not bucket:
            continue
        metric = next((m for m in bucket if m.get('type') == 'Primary'), bucket[0])
        data = metric['cvssData']
        return (label, data.get('baseScore'), data.get('baseSeverity') or metric.get('baseSeverity'),
                data.get('vectorString'), metric.get('exploitabilityScore'), metric.get('impactScore'))
    return None, None, None, None, None, None


def _products(record):
    """The vulnerable products the CPE configurations name, sorted: the product part of each CPE."""
    names = set()
    for configuration in record.get('configurations') or ():
        for node in (configuration.get('nodes') or ()) if isinstance(configuration, dict) else ():
            for match in (node.get('cpeMatch') or ()) if isinstance(node, dict) else ():
                parts = str(match.get('criteria') or '').split(':') if isinstance(match, dict) else []
                # A match that is not vulnerable is a platform the product runs on.
                if len(parts) > 4 and parts[4] not in ('', '*', '-') and match.get('vulnerable') is not False:
                    names.add(parts[4].replace('_', ' ').title())
    return sorted(names)


def _references(record):
    """The reference URLs, each once, in NVD's order."""
    urls = []
    for reference in record.get('references') or ():
        url = reference.get('url') if isinstance(reference, dict) else None
        if isinstance(url, str) and url and url not in urls:
            urls.append(url)
    return urls


def _level(score, most):
    """Low, medium or high for a sub-score out of `most`, read on a 0-10 scale."""
    if not isinstance(score, (int, float)) or isinstance(score, bool) or not most:
        return None
    score = score * 10 / most
    if score < 4:
        return settings.LOWTEXT
    return settings.MEDTEXT if score < 7 else settings.HIGHTEXT


def _content(cve, record):
    """The page's Markdown: the module's template, filled in from NVD's record."""
    label, score, severity, vector, exploitability, impact = _cvss(record)
    products, references = _products(record), _references(record)
    rows = [
        (settings.DESCTEXT, _cell(_description(record))),
        (settings.DATETEXT, datetime.datetime.now().strftime('%A, %d %B %Y')),
        (settings.REVTEXT, '1.0'),
        ('CVSS Score', '%s (%s)' % (score, severity) if score is not None and severity else 'Unknown (N/A)'),
    ]
    most = _SUBSCORE_MAX.get(label, (None, None))
    for name, level in ((settings.CHANCETEXT, _level(exploitability, most[0])), (settings.DMGTEXT, _level(impact, most[1]))):
        if level:
            rows.append((name, level))
    rows.append(('CVSS String', _cell(vector) if vector else 'Unknown'))
    if products:
        rows.append((settings.PRODTEXT, _cell(', '.join(products))))
    if references:
        rows.append((settings.REFTEXT, ', '.join(
            '[%s](%s)' % (url, url) if _LINK_RE.fullmatch(url) else _cell(url) for url in references)))
    lines = ["", "# **%s**" % settings.EWAHEADER, "", "## **%s**: %s" % (settings.VULNTEXT, cve), "", "",
             "|  |  |", "|:-|:----|"]
    lines += ["| **%s** | %s |" % (name, value) for name, value in rows]
    lines += ["", "", "<!-- Pagebreak -->", "", "", "## **%s**" % settings.ADDDESCTEXT, "", "...", "", "",
              "## **%s**" % settings.SOLTEXT, "", "...", "", "", "<!-- Pagebreak -->", "", "",
              "# %s" % settings.FAQTEXT]
    return '\n'.join(lines) + '\n' + settings.FAQCONTENT + "\n\n# %s\n" % settings.DISCTEXT + settings.DISCCONTENT + "\n"


def _tags(cve):
    """The operator's TAGS (a comma-separated list of quoted strings) and the CVE ID."""
    try:
        tags = list(ast.literal_eval(f"[{settings.TAGS}]"))
    except (ValueError, SyntaxError):
        tags = []
    return [str(tag) for tag in tags] + [cve]


def _create(wiki, cve):
    record = _nvd(cve)
    if record is None:
        return _text(f"`{cve}` does not exist in the NVD.")
    data = _graphql(wiki, _CREATE, {
        'content': _content(cve, record),
        'description': _summary(_description(record)),
        'editor': 'markdown',
        'isPublished': True,
        'isPrivate': False,
        'locale': _LOCALE,
        'path': '%s/%s' % (_FOLDER, cve),
        'tags': _tags(cve),
        'title': cve,
    })
    result = _pick(data, 'pages', 'create', 'responseResult') or {}
    if result.get('succeeded') is not True:
        message = _plain(result.get('message') or 'no reason given', 160)
        return _text(f"Wiki.js did not create the page for `{cve}`: `{message}`.")
    label, score, severity, vector, exploitability, impact = _cvss(record)
    fields = [
        {'name': 'CVE', 'value': cve},
        {'name': 'Page', 'value': f"[{cve}]({wiki[0]}/{_LOCALE}/{_FOLDER}/{cve})", 'stixtype': _MARKDOWN},
        {'name': 'CVSS %s' % label if label else 'CVSS',
         'value': ' / '.join(str(bit) for bit in (score, severity) if bit not in (None, '')) or 'unknown'},
        {'name': 'Products', 'value': len(_products(record))},
        {'name': 'References', 'value': len(_references(record))},
    ]
    return {'source': _SOURCE, 'responses': [{
        'preamble': f"Wiki.js page created for `{cve}`, from NVD's record:",
        'records': [{'fields': fields}], 'render': 'kv'}]}


# --- pdf: the CVE's Wiki.js page as a PDF ---------------------------------------

def _html(cve, content):
    """The page as HTML in the operator's templates, with their page breaks and table of contents."""
    with open(_MODULEDIR / settings.HTMLHEADER) as f:
        header = f.read()
    header = header.replace('%title%', settings.EWAHEADER).replace('%subtitle%', cve)
    header = header.replace('%date%', datetime.datetime.now().strftime('%A, %d %B %Y'))
    with open(_MODULEDIR / settings.HTMLFOOTER) as f:
        footer = f.read()
    body = pypandoc.convert_text(content, 'html', format='markdown', extra_args=['--section-divs', '--number-offset=0'])
    html = header + body + footer
    html = html.replace('<!-- Titlebreak -->', settings.HTMLTITLEBREAK)
    html = html.replace('<!-- Pagebreak -->', settings.HTMLPAGEBREAK)
    html = html.replace('<!-- TOC -->', settings.HTMLTOC)
    html = html.replace('</section>', '')
    if settings.HTMLTOC in html:
        sections = re.findall(r'<section id=[^>]+>', html, re.DOTALL)
        if sections:
            # Each heading closes its own section, so that the table of contents can point at it.
            html = re.sub(r'</h([1-6])>(?!</section>)', r'</h\1></section>', html)
        ids = [m.group(1) for m in (re.search(r'id="(.+?)"', section) for section in sections) if m]
        html = html.replace('%TOC%', ''.join(_TOC_ENTRY % (chapter, chapter) for chapter in ids))
    return html


def _pdf(wiki, cve):
    missing = [name for name in (settings.HTMLHEADER, settings.HTMLFOOTER, settings.HTMLCSS)
               if not (_MODULEDIR / name).is_file()]
    if missing:
        names = ', '.join('`%s`' % _plain(name, 200) for name in missing)
        return _text(f"EWA cannot make PDFs: its template files are missing in `commands/ewa/`: {names}.")
    pages = _pick(_graphql(wiki, _PAGES), 'pages', 'list') or []
    page_id = next((page.get('id') for page in pages if isinstance(page, dict) and page.get('title') == cve
                    and isinstance(page.get('id'), int) and not isinstance(page.get('id'), bool)), None)
    if page_id is None:
        return _text(f"There is no Wiki.js page for `{cve}` yet: make one with `@ewa create {cve}`.")
    content = _pick(_graphql(wiki, _SINGLE, {'id': page_id}), 'pages', 'single', 'content')
    if not isinstance(content, str) or not content.strip():
        return _text(f"The Wiki.js page for `{cve}` has no content.")
    css = weasyprint.CSS(filename=str(_MODULEDIR / settings.HTMLCSS),
                         base_url=str(_MODULEDIR / settings.HTMLTEMPLATEDIR) + '/')
    pdf = weasyprint.HTML(string=_html(cve, content), base_url=str(_MODULEDIR) + '/').write_pdf(stylesheets=[css])
    if not pdf:
        return _text(f"WeasyPrint made an empty PDF of the Wiki.js page for `{cve}`.")
    return {'source': _SOURCE, 'responses': [{'preamble': f"PDF of the Wiki.js page for `{cve}`."}],
            'uploads': [{'filename': cve + '.pdf', 'bytes': pdf}]}


def process(command, channel, username, params, files, conn):
    if len(params) < 2 or params[0].lower() not in ('create', 'pdf'):
        return _text(_USAGE)
    action, cve = params[0].lower(), params[1].upper()
    if not _CVE_RE.fullmatch(cve):
        return _text('Please specify the CVE number, e.g.: `CVE-2023-20855`!')
    wiki = _wiki()
    if wiki is None:
        return _text('EWA is not configured. Set the Wiki.js `url` and `token` in `settings.py`.')
    try:
        return _create(wiki, cve) if action == 'create' else _pdf(wiki, cve)
    except _Refused as refusal:
        return _text(str(refusal))
    except Exception:
        log.exception("ewa module error")
        return _text(_FAILED)
