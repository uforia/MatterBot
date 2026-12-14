#!/usr/bin/env python3
"""Refresh the MISP warninglists that feedarticles uses, from one commit of MISP's repository.

    python3 warninglists/update.py

Downloads each list in LISTS from https://github.com/MISP/misp-warninglists at
the newest commit of its main branch, writes it here as <name>.json, unchanged,
and writes that commit to SOURCE. Review the diff before committing it: a list
that grows can stop indicators from being kept.

The lists are CC0 1.0 (public domain). The X4BNet-derived VPN and datacenter
lists are MIT-licensed and are not used here.
"""

import json
import os
import sys
import urllib.request

REPO = 'MISP/misp-warninglists'
# Why each list is here: docs/FEEDS.md, "Indicators from the article".
LISTS = (
    # Domains, matched exactly (a subdomain of a listed domain is kept).
    'tranco10k', 'security-provider-blogpost', 'microsoft', 'google', 'rfc6761',
    # Address ranges that are never an attacker's.
    'rfc1918', 'rfc5735', 'rfc6598', 'rfc3849', 'ipv6-linklocal', 'multicast',
    # Hashes that turn up in IOC lists and are not malware.
    'empty-hashes', 'common-ioc-false-positive', 'eicar.com',
)
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = {'User-Agent': 'MatterBot warninglist update'}


def get(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=60) as response:
        return response.read()


def main():
    commit = json.loads(get(f'https://api.github.com/repos/{REPO}/commits/main'))['sha']
    for name in LISTS:
        body = get(f'https://raw.githubusercontent.com/{REPO}/{commit}/lists/{name}/list.json')
        data = json.loads(body)
        if not isinstance(data.get('list'), list) or data.get('type') not in ('cidr', 'hostname', 'string'):
            sys.exit(f'{name}: not a list feedarticles can use (type {data.get("type")!r})')
        with open(os.path.join(HERE, f'{name}.json'), 'wb') as f:
            f.write(body)
        print(f'{name}: {data["type"]}, {len(data["list"])} entries')
    with open(os.path.join(HERE, 'SOURCE'), 'w', encoding='utf-8') as f:
        f.write(f'https://github.com/{REPO}/tree/{commit}\n')
    print(f'from {REPO} at {commit}')


if __name__ == '__main__':
    main()
