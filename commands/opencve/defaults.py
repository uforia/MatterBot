#!/usr/bin/env python3

BINDS = ['@opencve']
CHANS = ['debug']
APIURL = {
    'opencve':
        {
            'url': 'https://<your-OpenCVE-instance>/api',
            # An organization API token (opc_org.<token_id>.<secret>), made on the
            # organization's settings page in OpenCVE. Sent as `Authorization: Bearer`.
            'token': '<your-OpenCVE-API-token>',
            # Basic authentication, for an instance without API tokens (before
            # OpenCVE 2.4): leave `token` as it is and set these two instead.
            'username': '<your-OpenCVE-username>',
            'password': '<your-OpenCVE-password>',
        },
}
CONTENTTYPE = 'application/json'
SEVERITIES = {
    'low': 3.9,
    'medium': 6.9,
    'high': 8.9,
    'critical': 10,
}
HELP = {
    'DEFAULT': {
        'args': None,
        'desc': 'Look up CVEs in an OpenCVE instance, with their EPSS score from FIRST. '
                'Subcommands are `cve` and `search`; a CVE ID on its own is a `cve` lookup.',
    },
    'search': {
        'args': '[text] [cvss:<low|medium|high|critical>]',
        'desc': 'Search for the CVEs whose ID or description holds the text, or that list a '
                'vendor of exactly that name, optionally only those with one CVSS v3.1 '
                'severity (OpenCVE filters on v3.1 alone). The 10 updated most recently are '
                'shown as a table with their CVSS, EPSS and CISA KEV listing, each looked up '
                'on its own. With more, a CSV file has the 100 updated most recently.',
    },
    'cve': {
        'args': '<CVE ID>',
        'desc': 'Show one CVE as a card: its title, the score and vector of each CVSS '
                'version, the EPSS score and percentile, the CISA KEV listing, the SSVC '
                'decision points, its weaknesses and products, and the description. '
                "OpenCVE's record is attached as JSON.",
    },
}

# Note: if you use the public OpenCVE API, you may end up being blocked if you overuse
# the API or otherwise hit the rate limits. Features may also not work. It is highly
# recommended to install and use your own OpenCVE instance for this module.
