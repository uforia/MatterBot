#!/usr/bin/env python3
"""What the reply shows.

The reports as a table, newest first, `tone` warning; each URL and address
typed `url` or `ipv4-addr`/`ipv6-addr`, so the renderer defangs them.
"""

from commands import cmdutils
import logging
import ipaddress
import re
import urllib.parse

import requests

log = logging.getLogger("MatterBot")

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

_SOURCE = 'PhishStats'
# Strict RFC-1123 hostname: no wildcard, path, quote, parenthesis or comma, so the host is safe in
# PhishStats' `_where` filter expression.
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
_TITLE = 160


def _cell(value):
    """A value, safe in a code span: no backtick, pipe or line break."""
    return ' '.join(str(value).replace('`', '').replace('|', '/').split())


def _reply(text):
    return {"messages": [{"text": text}]}


def _hostname(value):
    """The host name to search for: a domain as typed (refanged), or a URL's; None for anything else."""
    # A fully qualified name's trailing dot, as main took it.
    query, itype = cmdutils.classify(value.rstrip("."))
    if itype == cmdutils.URL:
        query = urllib.parse.urlsplit(query).hostname or ''
    elif itype != cmdutils.DOMAIN:
        return None
    name = query.strip(".").lower()
    return name if _DOMAIN_RE.match(name) else None


def _address(value):
    """The page's IP address, typed so the renderer defangs it."""
    try:
        version = ipaddress.ip_address(str(value).strip()).version
    except ValueError:
        return {"name": "IP", "value": str(value or "-")}
    return {"name": "IP", "value": str(value).strip(), "stixtype": f"ipv{version}-addr"}


def _row(hit):
    url = str(hit.get("url") or "")
    title = " ".join(str(hit.get("title") or "").split())
    if len(title) > _TITLE:
        # Phishing pages sometimes fill their <title> with thousands of characters.
        title = title[:_TITLE] + "…"
    code = str(hit.get("countrycode") or hit.get("country_code") or "")
    country = hit.get("countryname")
    fields = [
        {"name": "Date", "value": str(hit.get("date") or hit.get("date_added") or "-")},
        dict({"name": "URL", "value": url or "-"}, **({"stixtype": "url"} if url else {})),
        {"name": "Score", "value": str(hit.get("score")) if hit.get("score") is not None else "-"},
        cmdutils.country_field(code, country) if code or country else {"name": "Country", "value": "-"},
        _address(hit.get("ip")),
        {"name": "Title", "value": title or "-"},
    ]
    return {"fields": fields}


@cmdutils.ai_accepts(cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return _reply("Usage: `@phishstats <domain>`: searches PhishStats for the newest phishing reports "
                      "whose host name contains the domain.")
    name = _hostname(str(params[0]).strip())
    if name is None:
        return _reply(f"PhishStats: `{_cell(params[0])}` is not a domain or a URL. Give a host name such as `example.com`.")
    shown = f"`{_cell(name)}`"
    # PhishStats' `_where` takes a SQL-like grammar, `~` the wildcard: a host name containing the domain.
    query = {"_where": f"(host,like,~{name}~)", "_sort": "-date", "_size": settings.MAX_RESULTS}
    try:
        with requests.get(settings.APIURL, params=query, headers={"User-Agent": settings.USER_AGENT},
                          timeout=(10, settings.TIMEOUT), allow_redirects=False) as response:
            status = response.status_code
            try:
                hits = response.json()
            except ValueError:
                hits = None
    except requests.exceptions.Timeout:
        log.warning("phishstats: timeout after %ss", settings.TIMEOUT)
        return _reply(f"PhishStats did not answer within {settings.TIMEOUT} seconds. Try again later.")
    except Exception:
        log.exception("phishstats: request failed")
        return _reply("The PhishStats lookup failed; see the bot log for details.")
    if status != 200:
        log.warning("phishstats: HTTP %s for %s", status, name)
        return _reply(f"PhishStats returned HTTP {status} for {shown}.")
    if not isinstance(hits, list):
        return _reply(f"PhishStats sent no list of reports for {shown}.")
    hits = [hit for hit in hits if isinstance(hit, dict)]
    if not hits:
        return _reply(f"PhishStats has no phishing report for a host name containing {shown}.")
    section = {"preamble": f"PhishStats reports for host names containing {shown}, newest first:", "render": "table",
               "tone": "warning", "records": [_row(hit) for hit in hits]}
    if len(hits) >= int(settings.MAX_RESULTS):
        section["raw_markdown"] = f"_The newest {len(hits)} are shown; PhishStats may have more._"
    return {"source": _SOURCE, "responses": [section]}
