#!/usr/bin/env python3

"""The AI analyst's tools, reached through an MCP server instead of in-process.

With `AI.tools: "mcp"` MatterBot does not run a module itself when the analyst
asks for a lookup. It asks an MCP server to, with a key of its own
(matterbot_mcp.py --http, see docs/MCP.md). The API keys can then live with
that server, on another host, and the analyst spends that key's budget.

Nothing about what the analyst MAY do moves. ai_analyst.AIAnalyst still decides
which module, which indicator and how many calls, in _run_tool_call(); this only
replaces what happens after it has said yes. Two things keep the server from
widening that:

- The server's tool list can only NARROW the registry. A tool the server
  offers that is not a local module marked @cmdutils.aitool is ignored.
- What the server returns is text like any module's, and the analyst redacts
  and caps it like any module's.

Import-light, like matterbot_mcp.py: the MCP SDK is imported only inside
sdk_session(), which only runs in this mode.
"""

import asyncio
import contextlib
import logging
import time
from urllib.parse import urlsplit

log = logging.getLogger('MatterBot')

DEFAULT_TIMEOUT = 45    # seconds for one call; above the server's own module timeout
DEFAULT_REFRESH = 300   # seconds a fetched tool list is used
RETRY_AFTER = 30        # seconds before asking again after a failed fetch
_LOCAL = ('localhost', '127.0.0.1', '::1')


@contextlib.asynccontextmanager
async def sdk_session(url, key, timeout):
    """An initialised MCP client session over streamable HTTP. Needs `mcp` 2.x."""
    import httpx2
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async with httpx2.AsyncClient(headers={'Authorization': f'Bearer {key}'}, timeout=timeout) as http:
        async with streamable_http_client(url, http_client=http) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session


class McpTools(object):

    def __init__(self, url, key, timeout=DEFAULT_TIMEOUT, refresh=DEFAULT_REFRESH,
                 connect=sdk_session, clock=time.monotonic):
        if not url or not isinstance(url, str) or urlsplit(url).scheme not in ('http', 'https'):
            raise ValueError('AI.mcp_url must be the http(s) address of an MCP server, e.g. '
                             '"https://mcp.example.org/mcp"')
        if not key or not isinstance(key, str):
            raise ValueError('AI.mcp_key must be a key for that MCP server (see docs/MCP.md)')
        self.url = url
        self._key = key
        self.timeout = timeout
        self.refresh_seconds = refresh
        self._connect = connect
        self._clock = clock
        # None until the server has answered once: no tool is offered on a guess.
        self.names = None
        self._next_fetch = None
        if urlsplit(url).scheme == 'http' and urlsplit(url).hostname not in _LOCAL:
            log.warning(f"ai: AI.mcp_url {url} is plain http to another host: the key is sent unencrypted")

    def filter(self, registry):
        """The part of the local registry that the server will also run for this key."""
        if not self.names:
            return {}
        return {name: entry for name, entry in registry.items() if name in self.names}

    async def refresh(self, force=False):
        """Ask the server which tools this key has, unless that was done lately.

        If the server cannot be asked, the list it gave before stays in use: a
        tool that has gone is then refused by the server when it is called.
        """
        now = self._clock()
        if not force and self._next_fetch is not None and now < self._next_fetch:
            return
        try:
            async with asyncio.timeout(self.timeout):
                async with self._connect(self.url, self._key, self.timeout) as session:
                    listed = await session.list_tools()
            self.names = frozenset(tool.name for tool in listed.tools)
            self._next_fetch = now + self.refresh_seconds
            log.info(f"ai: MCP server {self.url} offers {len(self.names)} tool(s)")
        except Exception as error:
            self._next_fetch = now + RETRY_AFTER
            # One line, no traceback: a server that is down would otherwise fill
            # the log on every question. The error names no credential; the key
            # travels in a header, not in the address.
            log.error(f"ai: could not list the tools of MCP server {self.url} "
                      f"({type(error).__name__}); the AI has "
                      f"{'the tools it last saw' if self.names else 'no tools'} until it answers")

    async def call(self, name, query):
        """Run one lookup on the server and return its text. Never raises.

        The same contract as matterbot_core.CommandRunner.run_text(), whose
        place this takes: the reason for a failure goes to the log only.
        """
        text, _status = await self.call_outcome(name, query)
        return text

    async def call_outcome(self, name, query, window=None):
        """call(), with how it went: (text, status), as CommandRunner.run_outcome() says it.

        The server does not say why it refused, so a refusal is 'limited'
        when its sentence is about a limit and 'error' otherwise.
        """
        try:
            async with asyncio.timeout(self.timeout):
                async with self._connect(self.url, self._key, self.timeout) as session:
                    arguments = {'query': query, **({'window': window} if window else {})}
                    result = await session.call_tool(name, arguments)
        except asyncio.TimeoutError:
            log.warning(f"ai: MCP call {name} timed out after {self.timeout}s")
            return f"The {name} lookup timed out.", 'timeout'
        except Exception:
            log.exception(f"ai: MCP call {name} failed")
            return f"The {name} lookup failed with an internal error.", 'error'
        text = '\n'.join(part.text for part in (result.content or [])
                         if isinstance(getattr(part, 'text', None), str))
        if getattr(result, 'is_error', False):
            # A refusal by the server (a limit, a tool this key lost): its own
            # sentence says why. Logged here too, so the bot's log has it.
            log.warning(f"ai: MCP server refused {name}: {text[:200]!r}")
            status = 'limited' if 'limit' in text.lower() or 'budget' in text.lower() else 'error'
            return text or f"The {name} lookup failed with an internal error.", status
        return text, 'ok' if text else 'empty'
