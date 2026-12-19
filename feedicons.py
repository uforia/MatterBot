"""A feed source's icon at the start of its posts (#517), as a Mattermost custom emoji.

Mattermost shows another avatar on a post only when an incoming webhook sent
it: the web app honours `override_icon_url` only on a post marked
`from_webhook`, and from v12 the server removes both from every post made
through the REST API, which is how matterfeed posts. An emoji in the text works
on every version. So, with Modules.feed_icons on:

- A post starts with the custom emoji `feed_<module>` when Mattermost has it,
  and with the fallback emoji when it does not: a picker emoji, `:newspaper:`
  unless the setting names another. A module's `ICON` setting names its emoji
  instead, picker or custom, and is used as it is.
- After a cycle, matterfeed fetches the favicon of the site of each source
  that has no emoji yet, and uploads it as `feed_<module>`. Mattermost keeps it
  from then on: that is the cache. An emoji an operator uploads under that name
  is used the same way, and nothing is fetched for it.
- A site without an icon Mattermost can read is asked again after
  SITE_RETRY_DAYS. Until then the module's `<module>.icon` file says why.

Nothing is fetched for a source that names its `ICON`, for one that posts from
leak sites (LEAK_SITE), or for one without a site of its own: no URL, URLS
named per account, or a feed hosted by a feed service (FEED_SERVICES).

Mattermost reads PNG, JPEG, GIF and WebP for an emoji, at most 512 KiB and 1028
pixels a side, and scales it down to 128 itself. Of a `.ico` file, only a PNG
inside it is used. An SVG is not.

Stdlib only. The fetching is feedarticles.get(), passed in.
"""

import html.parser
import json
import os
import re
import struct
import time
import urllib.parse

DEFAULT_FALLBACK = 'newspaper'
SITE_RETRY_DAYS = 30
# What mattermostdriver raises when Mattermost takes no custom emoji from this
# account at all: switched off (501) or not allowed (403).
REFUSALS = ('FeatureDisabled', 'NotEnoughPermissions')
# Mattermost takes a request of at most 512 KiB; the form around the picture needs a little.
MAX_IMAGE_BYTES = 500_000
MAX_SIDE = 1028
PAGE_BYTES = 1_000_000
# The icons of one page tried, after the page itself.
MAX_TRIES = 3
# One site, all its requests together.
SITE_SECONDS = 20
TIMEOUT = (5, 10)
# Hosts whose icon is the feed service's, not the source's.
FEED_SERVICES = ('feedburner.com',)
# A first label that is only the feed's: feeds.example.org is example.org's.
_FEED_LABELS = ('feeds', 'feed', 'rss', 'api')

_NAME_RX = re.compile(r'[A-Za-z0-9_+-]{1,64}')
# Markdown that only counts at the start of a line: the icon goes above it.
_BLOCK_RX = re.compile(r'#{1,6}\s|\||>|[-*+]\s|\d+[.)]\s|```|~~~|    |\t')
_PNG = b'\x89PNG\r\n\x1a\n'
_READABLE = ('png', 'gif', 'jpeg', 'jpg', 'webp')
_DAY = 86400


class NoIcon(Exception):
    """The site has no icon Mattermost can read. The message says what was tried."""


def fallback(setting):
    """The emoji for a source without one of its own, from Modules.feed_icons; None when the setting is off.

    True is DEFAULT_FALLBACK. An emoji name is that emoji, and a name that
    cannot be one is DEFAULT_FALLBACK. Anything else is off.
    """
    if setting is True:
        return DEFAULT_FALLBACK
    if isinstance(setting, str) and setting.strip():
        return emoji(setting) or DEFAULT_FALLBACK
    return None


def emoji(value):
    """`value`, written `name` or `:name:`, as an emoji name; None when it cannot be one."""
    if not isinstance(value, str):
        return None
    name = value.strip().strip(':')
    return name if _NAME_RX.fullmatch(name) else None


def name_for(module_name):
    """The custom emoji a module's icon is uploaded as: feed_<module>."""
    return ('feed_' + re.sub(r'[^a-z0-9_+-]', '_', module_name.lower()))[:64]


def with_icon(icon, text):
    """`text` with `:icon:` in front: on its first line, or above it when that line must start with its Markdown."""
    if not icon:
        return text
    return f':{icon}:\n{text}' if _BLOCK_RX.match(text) else f':{icon}: {text}'


def site(settings):
    """The homepage whose icon is the source's, or None when nothing is fetched for it."""
    if emoji(settings.get('ICON')) or settings.get('LEAK_SITE'):
        return None
    url = settings.get('URL')
    if not isinstance(url, str):
        urls = settings.get('URLS')
        url = urls[0] if isinstance(urls, (list, tuple)) and urls else None
    if not isinstance(url, str):
        return None
    try:
        parts = urllib.parse.urlsplit(url.strip())
        host = (parts.hostname or '').rstrip('.')
    except ValueError:
        return None
    if parts.scheme not in ('http', 'https') or not host or host.endswith('.onion'):
        return None
    if any(host == service or host.endswith('.' + service) for service in FEED_SERVICES):
        return None
    labels = host.split('.')
    if labels[0] in _FEED_LABELS and len(labels) > 2:
        host = '.'.join(labels[1:])
    return f'{parts.scheme}://{host}/'


class _Links(html.parser.HTMLParser):
    """The page's <base href> and the <link> elements that name an icon."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base = None
        self.icons = []

    def handle_starttag(self, tag, attrs):
        attrs = {key: (value or '') for key, value in attrs}
        if tag == 'base' and self.base is None and attrs.get('href'):
            self.base = attrs['href'].strip()
        if tag != 'link' or not attrs.get('href'):
            return
        rel = attrs.get('rel', '').lower().split()
        touch = 'apple-touch-icon' in rel or 'apple-touch-icon-precomposed' in rel
        if 'icon' in rel or touch:
            self.icons.append((attrs['href'].strip(), attrs.get('type', '').lower(), attrs.get('sizes', '').lower(), touch))


def _side(sizes, touch):
    """The largest square side `sizes` names; an apple-touch-icon that names none is 180, by convention."""
    sides = [min(int(w), int(h)) for w, _, h in (s.partition('x') for s in sizes.split()) if w.isdigit() and h.isdigit()]
    return max(sides) if sides else (180 if touch else 0)


def links(page, url):
    """The icons the page at `url` names, the most promising first, and /favicon.ico last.

    A picture Mattermost reads comes before a `.ico` or one of no known type;
    an SVG is left out. Among equals, one of 48 to 512 pixels comes first, the
    larger the better.
    """
    parser = _Links()
    try:
        parser.feed(page)
        parser.close()
    except Exception:   # html.parser is lenient; a page it still cannot read names no icons
        pass
    base = urllib.parse.urljoin(url, parser.base) if parser.base else url
    ranked = []
    for href, kind, sizes, touch in parser.icons:
        address = urllib.parse.urljoin(base, href)
        path = urllib.parse.urlsplit(address).path.lower()
        ext = path.rsplit('.', 1)[-1] if '.' in path.rsplit('/', 1)[-1] else ''
        if urllib.parse.urlsplit(address).scheme not in ('http', 'https') or 'svg' in kind or ext == 'svg':
            continue
        readable = any(t in kind for t in _READABLE) or ext in _READABLE or touch
        side = _side(sizes, touch)
        ranked.append(((0 if readable else 1, 0 if 48 <= side <= 512 else 1, -min(side, 512)), address))
    found = []
    for _rank, address in sorted(ranked, key=lambda r: r[0]):
        if address not in found:
            found.append(address)
    favicon = urllib.parse.urljoin(url, '/favicon.ico')
    return [a for a in found if a != favicon] + [favicon]


def _ico_png(data):
    """The largest PNG inside a .ico file, or None: the others are bitmaps, which Mattermost does not read."""
    best = None
    try:
        count, = struct.unpack('<H', data[4:6])
        for i in range(min(count, 64)):
            entry = data[6 + 16 * i:22 + 16 * i]
            if len(entry) < 16:
                break
            side = entry[0] or 256
            size, offset = struct.unpack('<II', entry[8:16])
            image = data[offset:offset + size]
            if len(image) == size and image.startswith(_PNG) and (best is None or side > best[0]):
                best = (side, image)
    except struct.error:
        return None
    return best[1] if best else None


def readable(data):
    """(picture, extension) when `data` is a picture Mattermost takes as an emoji, else None.

    Known by its first bytes, not by what the server called it. The size of a
    PNG or a GIF is checked here; that of a JPEG or a WebP is Mattermost's to
    check.
    """
    if data[:4] == b'\x00\x00\x01\x00':
        data = _ico_png(data)
        if data is None:
            return None
    sides = None
    if data.startswith(_PNG) and len(data) >= 24:
        sides, ext = struct.unpack('>II', data[16:24]), 'png'
    elif data[:6] in (b'GIF87a', b'GIF89a') and len(data) >= 10:
        sides, ext = struct.unpack('<HH', data[6:10]), 'gif'
    elif data[:3] == b'\xff\xd8\xff':
        ext = 'jpg'
    elif data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        ext = 'webp'
    else:
        return None
    if sides and not all(0 < side <= MAX_SIDE for side in sides):
        return None
    if len(data) > MAX_IMAGE_BYTES:
        return None
    return data, ext


def _decode(body, charset):
    try:
        return body.decode(charset or 'utf-8', 'replace')
    except LookupError:   # a charset Python does not know
        return body.decode('utf-8', 'replace')


def find(home, get, clock=time.monotonic):
    """(picture, extension, address) of the icon of the site at `home`. Raises NoIcon.

    `get` is feedarticles.get(). The page first, for the icons it names, then
    at most MAX_TRIES of them, /favicon.ico last; all within SITE_SECONDS.
    """
    deadline = clock() + SITE_SECONDS
    tried = []
    try:
        body, url, charset = get(home, page=True, max_bytes=PAGE_BYTES, read_seconds=SITE_SECONDS)
        candidates = links(_decode(body, charset), url)
    except Exception as e:
        tried.append(f'{home}: {str(e) or type(e).__name__}')
        candidates = [urllib.parse.urljoin(home, '/favicon.ico')]
    if len(candidates) > MAX_TRIES:
        candidates = candidates[:MAX_TRIES - 1] + candidates[-1:]
    for address in candidates:
        left = deadline - clock()
        if left < 1:
            tried.append('out of time')
            break
        try:
            data, _url, _charset = get(address, page=False, max_bytes=MAX_IMAGE_BYTES, read_seconds=left)
        except Exception as e:
            tried.append(f'{address}: {str(e) or type(e).__name__}')
            continue
        picture = readable(data)
        if picture:
            return picture[0], picture[1], address
        tried.append(f'{address}: not a picture Mattermost reads')
    raise NoIcon('; '.join(tried) or 'nothing to try')


def held(path, now=None):
    """The reason in a module's `.icon` file while it holds, else None."""
    if not path:
        return None
    try:
        with open(path, encoding='utf-8') as f:
            record = json.load(f)
        if (time.time() if now is None else now) < float(record['until']):
            return str(record.get('reason') or 'no icon')
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def hold(path, reason, days=SITE_RETRY_DAYS, now=None):
    """Write the module's `.icon` file: no new look for its icon for `days`, and why."""
    if not path:
        return
    until = (time.time() if now is None else now) + days * _DAY
    temporary = f'{path}.tmp'
    with open(temporary, 'w', encoding='utf-8') as f:
        json.dump({'until': until, 'reason': reason}, f)
    os.replace(temporary, path)


def release(path):
    """Remove the module's `.icon` file, once its icon is in Mattermost."""
    if path:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
