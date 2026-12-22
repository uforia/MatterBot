#!/usr/bin/env python3

"""Shared helpers for command modules.

The commands side had no shared module -- every module that needed to work out
"is this string an IP, a domain, a URL, or a file hash?" hand-rolled its own
classifier. Five of them already had, and had already drifted into different
return shapes and vocabularies. This is the one place that logic should live.

`classify()` answers the *canonical* question -- what kind of indicator is this,
in a fixed vocabulary. It deliberately does NOT know how any particular vendor's
API names or routes that type; that mapping is genuinely per-module and stays in
the module. A module keeps its own tiny `type -> endpoint` table and calls this
for the detection half.

`accepts()` is the dispatch-side gate: a command that declares which types it
`handles()` is only run when the indicator matches. A command that declares
nothing accepts anything, so this is backwards-compatible and adopted per module.
That is what stops `@ioc 8.8.8.8` fanning an IP out to domain-only and hash-only
modules, each of which would otherwise answer with an error in the channel.

The accepted-types contract is declared with the `@handles(...)` decorator on a
module's `process()` -- on the handler itself, not in a separate `ACCEPTS` list
in defaults.py that can silently drift from what the code actually looks up.

Kept import-light (stdlib only) so it runs under the dependency-free test
runner, like feedutils on the feeds side.
"""

import copy
import datetime
import importlib
import ipaddress
import re
from pathlib import Path
from types import SimpleNamespace

# The canonical indicator vocabulary. A module's ACCEPTS lists a subset of these.
IP = 'ip'
IPV6 = 'ipv6'
CIDR = 'cidr'
DOMAIN = 'domain'
URL = 'url'
MD5 = 'md5'
SHA1 = 'sha1'
SHA256 = 'sha256'
CVE = 'cve'
ASN = 'asn'
TECHNIQUE = 'technique'

# CIDR is deliberately distinct from ip/ipv6: a module that looks up a single
# address (ipinfo, honeydb) is not the same as one that queries a netblock
# (abuseipdb check-block, CIRCL passive DNS). Keeping them separate is what lets
# a bare IP and a network route to different modules.
TYPES = (IP, IPV6, CIDR, DOMAIN, URL, MD5, SHA1, SHA256, CVE, ASN, TECHNIQUE)

# A human-readable list for the "that is not something I can look up" reply.
TYPES_HUMAN = ('an IP or IPv6 address, a CIDR range, a domain, a URL, a file hash (MD5/SHA1/SHA256), '
               'a CVE identifier, an AS number (AS15169), or an ATT&CK technique (T1059, T1059.001)')

_MD5_RE = re.compile(r'^[A-Fa-f0-9]{32}$')
_SHA1_RE = re.compile(r'^[A-Fa-f0-9]{40}$')
_SHA256_RE = re.compile(r'^[A-Fa-f0-9]{64}$')
_CVE_RE = re.compile(r'^CVE-(\d{4})-(\d{4,8})$', re.IGNORECASE)
# The AS prefix is required: a bare number is a port, a count or an id far more
# often than it is an AS number, and the AI analyst may look up whatever
# classifies.
_ASN_RE = re.compile(r'^AS(\d{1,10})$', re.IGNORECASE)
_ASN_MAX = 4294967295
# An ATT&CK technique or sub-technique: T1059, T1059.001. Only the shape is
# checked; whether MITRE defines that number is not.
_TECHNIQUE_RE = re.compile(r'^T(\d{4})(?:\.(\d{3}))?$', re.IGNORECASE)
_HOSTNAME_RE = re.compile(
    r'^(?=.{1,253}$)'
    r'(?:(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)\.)+'
    r'[a-zA-Z]{2,63}$'
)


def _refang(value):
    """Undo the common IoC defang tricks so a pasted indicator still classifies.

    Threat-intel indicators are routinely shared defanged (hxxp://, 8[.]8[.]8[.]8)
    so they are not clickable. A user pasting one after @ioc means the indicator,
    not a typo -- refang before classifying, and hand the refanged form back.
    """
    out = value.replace('[.]', '.').replace('(.)', '.').replace('{.}', '.')
    out = out.replace('[:]', ':').replace('[@]', '@').replace('(@)', '@')
    if out[:8].lower().startswith(('hxxps://', 'hxxp://')):
        out = re.sub(r'(?i)^hxxp', 'http', out, count=1)
    return out


def classify(value):
    """Return (normalized_value, canonical_type), or (value, None) if unknown.

    The type is one of TYPES. `None` means the string is not a recognisable
    indicator at all (a free-text query, a typo). Detection order matters: a
    64-hex string is a SHA256, never a domain, so hashes are checked first.
    """
    if value is None:
        return None, None
    raw = value.strip()
    if not raw:
        return raw, None

    # Hashes: an unadorned hex token of the right length. Check before anything
    # else, since these can never be a hostname or IP.
    if _SHA256_RE.match(raw):
        return raw.lower(), SHA256
    if _SHA1_RE.match(raw):
        return raw.lower(), SHA1
    if _MD5_RE.match(raw):
        return raw.lower(), MD5

    # Identifiers with a fixed shape. None can be a hostname (no dot, or a dot
    # before digits only) or an address, so the order relative to those checks
    # does not matter.
    match = _CVE_RE.match(raw)
    if match:
        return f'CVE-{match.group(1)}-{match.group(2)}', CVE
    match = _ASN_RE.match(raw)
    if match and int(match.group(1)) <= _ASN_MAX:
        return f'AS{int(match.group(1))}', ASN
    match = _TECHNIQUE_RE.match(raw)
    if match:
        sub = f'.{match.group(2)}' if match.group(2) else ''
        return f'T{match.group(1)}{sub}', TECHNIQUE

    norm = _refang(raw)

    # URL: keep the scheme; anything with an http(s) scheme is a URL, not a host.
    if norm[:8].lower().startswith(('http://', 'https://')):
        return norm, URL

    # An IPv6 zone (fe80::1%eth0) names an interface on one machine, so it is no
    # indicator, and ipaddress takes any text after the %: a backtick, a mention.
    # Refused here, or ip_network() below would take it as a range.
    if '%' in norm:
        return raw, None

    # IP (v4 or v6) before hostname -- an IP literal is never a hostname. A bare
    # address is matched here, so anything that only parses as a *network* below
    # necessarily carries a prefix and is a CIDR range, not a single address.
    try:
        addr = ipaddress.ip_address(norm)
        return norm, IPV6 if isinstance(addr, ipaddress.IPv6Address) else IP
    except ValueError:
        pass

    # CIDR range (e.g. 10.0.0.0/8, 2001:db8::/32). strict=False accepts a range
    # written with host bits set (8.8.8.8/24), matching how modules query it.
    try:
        ipaddress.ip_network(norm, strict=False)
        return norm, CIDR
    except ValueError:
        pass

    if _HOSTNAME_RE.match(norm):
        return norm.lower(), DOMAIN

    return raw, None


def accepts(command_entry, indicator_type):
    """Whether a command should run for an indicator of `indicator_type`.

    `command_entry` is the per-command dict the loader builds (it may carry an
    'accepts' list). The contract is opt-in and fail-open:

    - No 'accepts' declared -> True. The command takes anything (free-text args,
      or it simply has not been annotated yet). This is what keeps the change
      backwards-compatible and incrementally adoptable.
    - 'accepts' declared -> run only when the indicator type is in it. An
      unclassifiable indicator (indicator_type is None) matches nothing, so a
      type-aware command is correctly skipped rather than handed a junk value.
    """
    declared = command_entry.get('accepts') if command_entry else None
    if not declared:
        return True
    return indicator_type in declared


def params_for(command_entry, params):
    """The arguments to call a command with: `params`, with a declared indicator cleaned.

    A command that declares its types is only run for an argument classify()
    recognised, and classify() has by then also cleaned it: refanged
    (`8[.]8[.]8[.]8`, `hxxp://example[.]com/a`), a hash and a domain in lower
    case. That value is what the command gets, as it already does from the AI
    analyst and the MCP server, so no module has to clean it again.

    A command that declares nothing gets the text as typed: its first argument
    may be a subcommand or free text.
    """
    declared = command_entry.get('accepts') if command_entry else None
    if not declared or not params or not isinstance(params[0], str):
        return params
    value, indicator_type = classify(params[0])
    if indicator_type not in declared:
        return params
    return [value] + list(params[1:])


def normalise_accepts(value):
    """Validate a module's ACCEPTS declaration into a list of known types, or None.

    A misspelled or non-list ACCEPTS should not silently filter a module down to
    nothing (which would make it look broken); treat anything unusable as "not
    declared" -> accept-anything, the safe default. Unknown type strings are
    dropped so a typo like 'ipv4' cannot make a rule that never matches.
    """
    if not value or not isinstance(value, (list, tuple, set)):
        return None
    known = [t for t in value if t in TYPES]
    return known or None


def handles(*types):
    """Declare the indicator types a command's `process()` accepts.

    The contract lives on the handler function, so it cannot drift from what the
    code actually looks up the way a separate ACCEPTS list in defaults.py could.
    The loader reads the attribute this attaches and feeds it through
    `normalise_accepts` -> the command entry's 'accepts', which `accepts()` gates
    dispatch on. Declaring nothing (no decorator) still means accept-anything.

        @handles(IP, IPV6, CIDR)
        def process(command, channel, username, params, files, conn):
            ...
    """
    def decorate(func):
        func.accepts = tuple(types)
        return func
    return decorate


def declared(process):
    """What a command's process() declares about itself, in registry form.

    Read from the code on every start, never from the saved bindmap: that file
    exists to keep an operator's binds and channels, and an entry saved by an
    older version has no `aitool` key at all -- which left a long-running
    deployment with every module hidden from the AI analyst.
    """
    return {
        'accepts': normalise_accepts(getattr(process, 'accepts', None)),
        'aitool': bool(getattr(process, 'aitool', False)),
        'ai_accepts': normalise_accepts(getattr(process, 'ai_accepts', None)),
        'window': bool(getattr(process, 'window', False)),
    }


def takes_window(func):
    """Declare that a command's process() reads an optional window after the indicator (#541).

        @ripewhois AS3333 90d
        @ripewhois AS3333 2026-10-01

    The AI analyst and the MCP server then offer an optional `window` argument
    for this command, checked with window_days() before process() sees it as
    params[1]. How long a window the module allows is the module's to say.
    """
    func.window = True
    return func


_WINDOW_RE = re.compile(r'(?i)([0-9]{1,4})([dw])')
# The `window` argument, as the AI analyst and the MCP server describe it.
WINDOW_DESCRIPTION = ('how far back to look, optional: a number of days or weeks ("90d", "12w") '
                      'or a start date ("2026-10-01"). Leave it out for the source\'s default.')


def window_days(text, today=None):
    """How many days back a window reaches, or None if `text` names no window.

    A number of days or weeks ('90d', '12w'), or a start date in the past
    ('2026-10-01'). A date today or later, or zero days, names none.
    """
    text = text.strip() if isinstance(text, str) else ''
    match = _WINDOW_RE.fullmatch(text)
    if match:
        days = int(match.group(1)) * (7 if match.group(2).lower() == 'w' else 1)
    else:
        try:
            start = datetime.date.fromisoformat(text)
        except ValueError:
            return None
        days = ((today or datetime.date.today()) - start).days
    return days if days > 0 else None


def ai_accepts(*types):
    """Declare the indicator types the AI analyst may call this command with.

    For a module that cannot declare `handles()`: dispatch filters every
    command by the type of its first word, so a module whose first word is a
    subcommand (`@hackertarget dns example.com`) would stop answering. Such a
    module can still serve the AI on a bare indicator; this tells the analyst
    which types to offer it for, and leaves dispatch alone.

        @cmdutils.ai_accepts(cmdutils.DOMAIN, cmdutils.IP)
        @cmdutils.aitool
        def process(command, channel, username, params, files, conn):
            ...
    """
    def decorate(func):
        func.ai_accepts = tuple(types)
        return func
    return decorate


# Registry keys set from the code on every start, never saved: `process` is a
# function, and `help`, `ratelimit` and `cache_seconds` are reloaded from the
# module's defaults/settings.
RUNTIME_KEYS = ('help', 'process', 'ratelimit', 'cache_seconds')


class RateLimited(Exception):
    """Raise from process() when the API answers that its rate limit is reached.

    MatterBot then stops calling the module until `retry_after` seconds have
    passed (60 if the API did not say), for every caller, and tells the caller
    so. Without it the module keeps being called, and each call is refused by
    the API in turn.

        if response.status_code == 429:
            raise cmdutils.RateLimited(response.headers.get('Retry-After'))
    """

    def __init__(self, retry_after=None):
        try:
            self.retry_after = max(0.0, float(retry_after))
        except (TypeError, ValueError):
            # Absent, or an HTTP date instead of a number of seconds.
            self.retry_after = None
        super().__init__('the API is rate limiting requests')


def bindmap_entries(commands, keep=None):
    """The command registry as saved to bindmap.json: without the runtime-only keys.

    `keep` is saved entries of modules that are not loaded now but should keep
    their binds, such as one that could not be imported on this start. A loaded
    module's entry wins over one in `keep`.
    """
    entries = {
        name: copy.deepcopy({k: v for k, v in entry.items() if k not in RUNTIME_KEYS})
        for name, entry in commands.items()
    }
    for name, entry in (keep or {}).items():
        if name not in entries:
            entries[name] = copy.deepcopy({k: v for k, v in entry.items() if k not in RUNTIME_KEYS})
    return entries


def drop_unloaded(commands):
    """Remove registry entries whose module was not loaded on this start.

    bindmap.json keeps an entry for every module it has ever seen. One whose
    command.py is gone (removed, renamed, or skipped at load) never gets a
    `process` or `help`: running it raised KeyError, and so did saving the
    bindmap, which then failed on every bind change. Returns the removed names.
    """
    stale = sorted(name for name, entry in commands.items()
                   if not callable((entry or {}).get('process')))
    for name in stale:
        del commands[name]
    return stale


def aitool(func):
    """Offer a command's `process()` to the AI analyst as a callable tool.

    Opt-in and read-only. Declared on the handler for the same reason `handles`
    is: "this lookup is safe to hand to a model" is a claim about what the code
    does -- it has no side effects, it costs nothing surprising to call, and its
    output is fit to leave the host -- so it belongs against the code rather than
    in a config file that can drift from it. Undecorated means not a tool, which
    is why a newly added module is never silently reachable by a model.

    This is the developer's half of the gate. The operator's half is
    `AI.modules` / `AI.blocked_modules` in the config, which can only narrow this
    set further, never widen it.

        @cmdutils.handles(cmdutils.DOMAIN)
        @cmdutils.aitool
        def process(command, channel, username, params, files, conn):
            ...
    """
    func.aitool = True
    return func


# --- Structured output ----------------------------------------------------------

MARKDOWN = 'x-mb:markdown'
# The flag is an emoji outside any code span, so a flagged country is the module's
# Markdown: shown only for a code of two letters and a name that cannot leave the
# code span it goes in (letters, digits, spaces and . , ' ( ) -, no backtick).
_COUNTRY_CODE_RE = re.compile(r'[A-Za-z]{2}')
_COUNTRY_NAME_RE = re.compile(r"[\w .,'()-]+")


def country_field(code, country=None, name='Country', group=None):
    """A structured field for a country, with its flag where that is safe.

    `code` is the API's country code and `country` its name for it; without a
    name the code is shown. A code and name that pass the checks become
    ``:flag-us: `United States```, typed x-mb:markdown. Anything else is a plain
    data field without a flag, so API text never reaches Markdown unchecked.
    """
    shown = str(code if country is None else country)
    if _COUNTRY_CODE_RE.fullmatch(str(code)) and _COUNTRY_NAME_RE.fullmatch(shown):
        field = {'name': name, 'value': f':flag-{str(code).lower()}: `{shown}`', 'stixtype': MARKDOWN}
    else:
        field = {'name': name, 'value': shown}
    if group:
        field['group'] = group
    return field


def load_module(package, file, name):
    """A file of a command module (`defaults`, `settings`, `store`), or None where it does not exist.

    `package` and `file` are the calling module's `__package__` and `__file__`.
    The file is imported from the module's own package; a module that was
    imported with the command directory itself on sys.path has no package, so
    its directory name stands in, and failing that the bare name is tried.
    """
    package = package or Path(file).parent.name
    try:
        return importlib.import_module(f'.{name}', package=package)
    except ModuleNotFoundError:
        try:
            return importlib.import_module(name)
        except ModuleNotFoundError:
            return None


def load_settings(package, file):
    """A command module's settings: its defaults.py, with its settings.py on top where there is one.

    Used as `settings = cmdutils.load_settings(__package__, __file__)`. Every
    command module carried its own copy of this until they shared this one.
    """
    merged = {}
    for module in (load_module(package, file, 'defaults'), load_module(package, file, 'settings')):
        if module:
            merged.update((k, v) for k, v in vars(module).items() if not k.startswith('__'))
    return SimpleNamespace(**merged)
