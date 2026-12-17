#!/usr/bin/env python3
"""What the reply shows.

The file in groups (File, Seen, Detection) and the matched rules as a second
section, one line per rule in the card; values collected over all scans and
shown once.
"""

from commands import cmdutils
import logging
import re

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

# Hex-only hash shapes. Anchored to prevent operator-supplied junk from
# being passed as `search_term` — yaraify echoes the term in error
# responses, so a clean validator keeps the JSON body well-formed.
_HASH_RE = {
    "md5": re.compile(r"^[A-Fa-f0-9]{32}$"),
    "sha1": re.compile(r"^[A-Fa-f0-9]{40}$"),
    "sha256": re.compile(r"^[A-Fa-f0-9]{64}$"),
}


def _classify_hash(value):
    for kind, rx in _HASH_RE.items():
        if rx.match(value):
            return kind
    return None


def _cell(value):
    """Text from the API, made safe for a code span in a table cell."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _unique(values):
    return list(dict.fromkeys(str(value) for value in values if value))


def _listed(values, limit):
    shown = ', '.join(values[:limit])
    return shown + (f" and {len(values) - limit} more" if len(values) > limit else '')


def _field(group, name, value):
    return {'name': name, 'value': value, 'group': group}


def _record_sections(data):
    """The sections for one `lookup_hash` answer, or None if it is not one.

    `data` holds the file under `metadata` and one entry per scan under
    `tasks`. A file scanned ten times matched the same rules ten times, so the
    rule names, ClamAV signatures and file names are collected over all scans
    and each is shown once.
    """
    if not isinstance(data, dict):
        return None
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    tasks = [task for task in data.get("tasks") or [] if isinstance(task, dict)]
    if not metadata and not tasks:
        return None

    def collected(key):
        return [item for task in tasks if isinstance(task.get(key), list) for item in task[key]]

    rules = _unique(match.get("rule_name") for match in collected("static_results") + collected("unpack_results")
                    if isinstance(match, dict))
    clamav = _unique(item for item in collected("clamav_results") if isinstance(item, str))
    names = _unique(task.get("file_name") for task in tasks)

    def present(group, rows):
        return [_field(group, label, metadata[key]) for label, key in rows if metadata.get(key) not in (None, "")]

    fields = present("File", (("SHA256", "sha256_hash"), ("File type", "file_type_mime"), ("Size", "file_size")))
    if names:
        fields.append(_field("File", "File names", _listed(names, 5)))
    fields += present("Seen", (("First seen", "first_seen"), ("Last seen", "last_seen"), ("Sightings", "sightings")))
    fields.append(_field("Seen", "Scans", len(tasks)))
    if clamav:
        fields.append(_field("Detection", "ClamAV", _listed(clamav, 10)))
    sections = [{"records": [{"fields": fields}]}]
    if not rules:
        sections.append({"preamble": "No YARA rule matched in any scan."})
        return sections
    shown = rules[: settings.MAX_RULES]
    section = {"paragraph": f"Matched YARA rules ({len(rules)})", "render": "table",
               "records": [{"fields": [{"name": "Rule", "value": rule}]} for rule in shown]}
    if len(rules) > len(shown):
        section["raw_markdown"] = f"_… {len(rules) - len(shown)} more rule(s); see yaraify.abuse.ch for the full set._"
    sections.append(section)
    return sections


@cmdutils.handles(cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if not params:
        return {
            "messages": [
                {
                    "text": "Usage: `@yaraify <MD5|SHA1|SHA256>` — looks up a "
                    "file hash on abuse.ch Yaraify and reports matched YARA rules."
                }
            ]
        }

    raw = params[0].strip()
    hash_kind = _classify_hash(raw)
    if not hash_kind:
        return {
            "messages": [
                {
                    "text": f"`{params[0]}` does not look like an MD5/SHA1/SHA256 "
                    "hex hash. Pass a 32/40/64-character hexadecimal string."
                }
            ]
        }

    headers = {"Content-Type": settings.CONTENTTYPE}
    auth_key = settings.APIURL["yaraify"].get("key") or ""
    if auth_key:
        headers["Auth-Key"] = auth_key

    body = {"query": "lookup_hash", "search_term": raw}

    try:
        response = requests.post(
            settings.APIURL["yaraify"]["url"],
            json=body,
            headers=headers,
            timeout=(10, settings.TIMEOUT),
            allow_redirects=False,
        )
    except requests.exceptions.Timeout:
        log.warning("yaraify: request timed out after %ss", settings.TIMEOUT)
        return {
            "messages": [
                {
                    "text": f"Yaraify request timed out after {settings.TIMEOUT}s. "
                    "Try again later."
                }
            ]
        }
    except requests.exceptions.RequestException:
        log.exception("yaraify: request failed")
        return {
            "messages": [
                {"text": "Yaraify request failed. Check bot logs for details."}
            ]
        }

    if response.status_code != 200:
        log.warning("yaraify: HTTP %s for %s", response.status_code, raw)
        return {
            "messages": [
                {
                    "text": f"Yaraify returned HTTP {response.status_code} for "
                    f"`{raw}`."
                }
            ]
        }

    try:
        data = response.json()
    except ValueError:
        log.exception("yaraify: non-JSON response")
        return {
            "messages": [
                {"text": "Yaraify returned a malformed response body."}
            ]
        }

    if not isinstance(data, dict):
        return {
            "messages": [
                {"text": "Yaraify returned a malformed response body."}
            ]
        }
    status = data.get("query_status")
    if status == "no_results":
        return {
            "messages": [
                {"text": f"Yaraify has no record for `{raw}` ({hash_kind})."}
            ]
        }
    if status == "illegal_search_term":
        return {
            "messages": [
                {"text": f"Yaraify rejected `{raw}` as an invalid search term."}
            ]
        }
    if status != "ok":
        # Includes "http_post_expected", "illegal_hash", "missing_hash",
        # and any future status strings — surface verbatim so the operator
        # can diagnose without reading bot logs.
        return {
            "messages": [
                {"text": f"Yaraify query_status=`{_cell(status)}` for `{raw}`."}
            ]
        }

    # One object for the file that was asked for; older answers held a list.
    answer = data.get("data")
    records = [_record_sections(item) for item in (answer if isinstance(answer, list) else [answer])]
    sections = [section for record in records if record for section in record]
    if not sections:
        return {
            "messages": [
                {"text": f"Yaraify returned status=ok but no samples for `{raw}`."}
            ]
        }
    sections[0]["preamble"] = f"Results for `{raw}` ({hash_kind}):"
    return {"source": "Yaraify", "responses": sections}
