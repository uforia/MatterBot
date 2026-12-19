"""The indicators that the article behind a feed post publishes (#437).

A feed post holds a title, a link and at most 400 characters of description.
The indicators a research post publishes are in the article itself, so for the
feed modules an operator names in Modules.feedstore_articles, matterfeed reads
the article after it has posted, and keeps what it finds in the feed store
(see feedstore). The article itself is not kept.

What counts, measured on 63 articles of 23 feeds (docs/FEEDS.md, "Indicators
from the article"):

- A hash always: nobody defangs a hash, and an article names one for a reason.
- A CVE identifier or an ATT&CK technique, as the post's own text does.
- An IP address, a domain or a URL only when the author defanged it
  (`185.196.9[.]74`, `evil[.]example`, `hxxps://`). Undefanged, a domain in an
  article is mostly code or prose (`subprocess.run`, `vb.net`, `document.open`),
  a URL a reference, and an IP address now and then a version number.
- A domain needs a real top-level domain even when it is defanged: authors
  defang file names too (`svchost[.]exe`).
- Never the article's own site.
- Never a value on a MISP warninglist (warninglists/). Domains are matched
  exactly: `workers.dev` is popular, `evil.workers.dev` is an indicator. A URL
  is listed when its host is in a listed address range, or when it is no more
  than a listed name (`https://www.bing.com/`): a file on a popular host
  (`raw.githubusercontent.com/x/y.ps1`) is an indicator.

Stdlib only, except `requests`, which is imported when an article is fetched.
"""

import html.parser
import ipaddress
import json
import re
import socket
import time
import urllib.parse
from pathlib import Path

import ai_analyst
import feedstore
from commands import cmdutils

WARNINGLISTS = Path(__file__).resolve().parent / 'warninglists'
AGENT = 'MatterBot RSS Automation 1.0'
# Enough for any article; a page that is larger is read this far.
MAX_BYTES = 4_000_000
TIMEOUT = (10, 30)
# The whole of one page, whatever the server's pace: TIMEOUT holds per read only.
READ_SECONDS = 60
MAX_REDIRECTS = 3

HASHES = frozenset({cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256})
_ALWAYS = HASHES | {cmdutils.CVE, cmdutils.TECHNIQUE}
_IF_DEFANGED = frozenset({cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL})
# The defangings cmdutils.classify() undoes.
_DEFANGED_RE = re.compile(r'\[\.\]|\(\.\)|\{\.\}|\[:\]|\[@\]|\(@\)|hxxps?', re.IGNORECASE)
_SPLIT_RE = re.compile(r'[\s,;|]+')

# Not the article: menus, scripts, footers.
_SKIP = frozenset({'script', 'style', 'noscript', 'svg', 'template', 'head', 'nav', 'header',
                   'footer', 'aside', 'form', 'button', 'select'})
_BLOCK = frozenset({'p', 'div', 'br', 'li', 'tr', 'td', 'th', 'pre', 'code', 'table', 'ul', 'ol',
                    'section', 'article', 'blockquote', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'dd', 'dt'})


class FetchError(Exception):
    """The article could not be read. `retry` says whether a later attempt could do better."""

    def __init__(self, reason, retry=True):
        super().__init__(reason)
        self.retry = retry


class _Text(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts, self.skipping = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self.skipping += 1
        elif tag in _BLOCK:
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if tag in _SKIP:
            self.skipping = max(0, self.skipping - 1)
        elif tag in _BLOCK:
            self.parts.append('\n')

    def handle_data(self, data):
        if not self.skipping:
            self.parts.append(data)


def article_text(page):
    """The text of an HTML page, without its scripts, menus and footers."""
    parser = _Text()
    parser.feed(page)
    parser.close()
    return ''.join(parser.parts)


class Warninglists:
    """MISP warninglists (https://github.com/MISP/misp-warninglists), as feedarticles applies them."""

    def __init__(self, directory=None):
        directory = WARNINGLISTS if directory is None else directory
        self.networks, self.names, self.strings, self.loaded = [], set(), set(), []
        for path in sorted(Path(directory).glob('*.json')):
            data = json.loads(path.read_text(encoding='utf-8'))
            kind, values = data.get('type'), [str(v).strip().lower() for v in data.get('list') or ()]
            if kind == 'cidr':
                for value in values:
                    try:
                        self.networks.append(ipaddress.ip_network(value, strict=False))
                    except ValueError:
                        continue
            elif kind == 'hostname':
                self.names.update(_bare(value.strip('.')) for value in values)
            elif kind == 'string':
                self.strings.update(values)
            else:
                continue
            self.loaded.append(path.stem)
        if not self.loaded:
            # Without them a search for a common domain finds half the store.
            raise ValueError(f'no warninglists in {directory}')

    def listed(self, value, kind):
        if kind in (cmdutils.IP, cmdutils.IPV6):
            address = ipaddress.ip_address(value)
            return any(address.version == net.version and address in net for net in self.networks)
        if kind == cmdutils.DOMAIN:
            return _bare(value.lower()) in self.names
        if kind in HASHES:
            return value.lower() in self.strings
        if kind == cmdutils.URL:
            return self._listed_url(value)
        return False

    def _listed_url(self, value):
        try:
            parts = urllib.parse.urlsplit(value)
            name = (parts.hostname or '').lower()
        except ValueError:
            return False
        try:
            address = ipaddress.ip_address(name)
        except ValueError:
            return parts.path in ('', '/') and not parts.query and _bare(name) in self.names
        return any(address.version == net.version and address in net for net in self.networks)


def _bare(name):
    return name[4:] if name.startswith('www.') else name


def _host(value, kind):
    if kind == cmdutils.URL:
        try:
            return (urllib.parse.urlsplit(value).hostname or '').lower()
        except ValueError:
            return ''
    return value.lower() if kind == cmdutils.DOMAIN else ''


def page_host(link):
    """The host of an article's link, lower case; '' for none."""
    return _host(link, cmdutils.URL) if isinstance(link, str) else ''


def _own(host, page_host):
    """`host` is the article's site: the same name, a part of it, or a name under it."""
    if not host or not page_host:
        return False
    return host == page_host or host.endswith('.' + page_host) or page_host.endswith('.' + host)


def indicators(text, page_host='', lists=None):
    """{value: type} for the indicators in an article's text, as the module docstring says."""
    page_host = (page_host or '').lower()
    found = {}
    for token in _SPLIT_RE.split(text or ''):
        if not token:
            continue
        defanged = bool(_DEFANGED_RE.search(token))
        for value, kind in ai_analyst.extract_indicators(token).items():
            if kind not in _ALWAYS and not (kind in _IF_DEFANGED and defanged):
                continue
            if kind == cmdutils.DOMAIN and not ai_analyst.is_plausible_tld(value.rsplit('.', 1)[-1]):
                continue
            if _own(_host(value, kind), page_host):
                continue
            if lists is not None and lists.listed(value, kind):
                continue
            found[feedstore.canonical(value, kind)] = kind
    return found


# --- Fetching ----------------------------------------------------------------

def _public(url, resolve):
    """Raise FetchError unless `url` is http(s) on a standard port, at a public address."""
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise FetchError('not a URL', retry=False)
    if parts.scheme not in ('http', 'https') or not parts.hostname:
        raise FetchError('not an http(s) URL', retry=False)
    if port not in (None, 80, 443):
        raise FetchError(f'port {port} is not a web server\'s', retry=False)
    try:
        addresses = {str(ipaddress.ip_address(parts.hostname))}
    except ValueError:
        try:
            addresses = {info[4][0] for info in resolve(parts.hostname, port or 443, proto=socket.IPPROTO_TCP)}
        except OSError as e:
            raise FetchError(f'name not resolved: {type(e).__name__}')
    # A feed decides where its links point; matterfeed must not be sent into
    # the network it runs in.
    for address in addresses:
        if not ipaddress.ip_address(address.split('%')[0]).is_global:
            raise FetchError('the address is not a public one', retry=False)


def fetch(url, session=None, resolve=socket.getaddrinfo):
    """The HTML of the article at `url`. Raises FetchError."""
    body, _url, encoding = get(url, session, resolve)
    try:
        return body.decode(encoding or 'utf-8', 'replace')
    except LookupError:   # a charset Python does not know
        return body.decode('utf-8', 'replace')


def get(url, session=None, resolve=socket.getaddrinfo, page=True, max_bytes=None,
        timeout=None, read_seconds=None):
    """(body, url, charset): what `url` serves, the address it came from in the end, the charset the server named.

    Raises FetchError. Redirects are followed by hand, at most MAX_REDIRECTS,
    so that each one is checked like the link itself. `page`: only a web page
    is read, and one larger than `max_bytes` is read that far. Otherwise any
    type is read, and a body larger than `max_bytes` is refused: a picture cut
    off is no picture. Left out, the limits are MAX_BYTES, TIMEOUT and
    READ_SECONDS.
    """
    max_bytes = MAX_BYTES if max_bytes is None else max_bytes
    timeout = TIMEOUT if timeout is None else timeout
    read_seconds = READ_SECONDS if read_seconds is None else read_seconds
    if session is None:
        import requests  # not at module level: the test runner has no requests
        with requests.Session() as session:
            return get(url, session, resolve, page, max_bytes, timeout, read_seconds)
    for _hop in range(MAX_REDIRECTS + 1):
        _public(url, resolve)
        try:
            response = session.get(url, headers={'User-Agent': AGENT}, timeout=timeout,
                                   stream=True, allow_redirects=False)
        except Exception as e:   # requests' errors, without importing requests here
            raise FetchError(f'{type(e).__name__}')
        try:
            if response.status_code in (301, 302, 303, 307, 308) and response.headers.get('Location'):
                url = urllib.parse.urljoin(url, response.headers['Location'])
                continue
            if response.status_code in (404, 410):
                raise FetchError(f'HTTP {response.status_code}', retry=False)
            if response.status_code != 200:
                raise FetchError(f'HTTP {response.status_code}')
            kind = (response.headers.get('Content-Type') or '').lower()
            if page and 'html' not in kind:
                raise FetchError(f'not a web page ({kind.split(";")[0] or "no type"})', retry=False)
            body, deadline = b'', time.monotonic() + read_seconds
            try:
                for chunk in response.iter_content(65536):
                    body += chunk
                    if len(body) >= max_bytes and page:
                        break
                    if len(body) > max_bytes:
                        raise FetchError(f'larger than {max_bytes} bytes', retry=False)
                    if time.monotonic() > deadline:
                        raise FetchError(f'not read within {read_seconds} seconds')
            except FetchError:
                raise
            except Exception as e:   # the connection broke off mid-page
                raise FetchError(f'{type(e).__name__}')
            return body[:max_bytes], url, response.encoding
        finally:
            response.close()
    raise FetchError('too many redirects', retry=False)
