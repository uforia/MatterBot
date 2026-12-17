#!/usr/bin/env python3

# Local-tool wrap (no @ioc binding — explicit invocation only, since the
# probe makes outbound HTTP requests).
BINDS = ['@httpx', '@hx']
CHANS = ['debug']
# Optional explicit path to the projectdiscovery httpx binary. Leave empty to
# pick it up from $PATH via shutil.which('httpx'). Useful when httpx is
# installed at ~/go/bin/httpx and not on the bot's PATH.
HTTPX_BIN = ''
# Seconds the bot waits for httpx, which waits up to 15 seconds for the target.
TIMEOUT_SECS = 30
HELP = {
    'DEFAULT': {
        'args': '<URL|host[:port]>',
        'desc': 'Probe one URL or host name with ProjectDiscovery\'s httpx: status, title, server, technologies, address, CDN and TLS certificate. Requires the httpx binary on the bot\'s PATH, or `HTTPX_BIN` in settings.py.',
    },
}
