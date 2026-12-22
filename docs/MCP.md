# MatterBot as an MCP server

`matterbot_mcp.py` serves MatterBot's lookup modules to MCP clients such as
Claude Code, Claude Desktop, Cursor or your own agent. Mattermost is not
involved: the server runs with or without the bot.

It runs in one of two ways:

- **Local, for one person.** The client starts the program and talks to it over
  stdin/stdout. There is no key and no network listener: whoever can start the
  process can use it, with the API keys in your `commands/<module>/settings.py`
  files. This is the default, described first.
- **Shared, over HTTP.** One server that several people or agents connect to.
  Every request needs a key, and a key names the modules it may call and how
  often. See [A shared server](#a-shared-server-http-and-keys).

## Install

```
pip install -r requirements.txt -r requirements-mcp.txt
```

`requirements-mcp.txt` adds the MCP SDK (`mcp`, version 2). MatterBot itself
does not need it.

## Connect a client

Claude Code:

```
claude mcp add matterbot -- python3 /path/to/MatterBot/matterbot_mcp.py
```

Clients configured with JSON (Claude Desktop, Cursor):

```json
{
  "mcpServers": {
    "matterbot": {
      "command": "python3",
      "args": ["/path/to/MatterBot/matterbot_mcp.py"]
    }
  }
}
```

The server reads `config.yaml` from the MatterBot directory, wherever the client
starts it from. Use `--config <file>` for another file. `--debug` logs to stderr
at debug level.

## Tools

| Tool | What it does |
|---|---|
| one per module, e.g. `crtsh` | Looks one indicator up in that source. |
| `ioc_lookup` | Looks one indicator up in every source that accepts its type, like `@ioc`. |
| `list_modules` | Lists the sources and the indicator types each accepts. |
| `seen_before` | Whether the team looked one indicator up before: when, where, with which command and how many sources had something. Asks no source. Only with a key, and only when `Modules.seen` is on and the file is shared with MatterBot ([Who looked before](OPERATIONS.md#who-looked-before-seen)). |

Every lookup takes one argument, `query`: an IP or IPv6 address, a CIDR range, a
domain, a URL, a file hash, a CVE identifier, an AS number (`AS15169`) or an ATT&CK
technique (`T1059.001`). Defanged indicators (`8.8.8[.]8`, `hxxps://`) are
accepted. Anything that is not an indicator is refused before a module sees it.
A module marked `@cmdutils.takes_window` (`ripewhois`) also takes an optional
`window`: a number of days or weeks (`90d`, `12w`) or a start date
(`2026-10-01`), refused when it is none of those.

## Which modules are exposed

A module becomes a tool only if all of these hold:

1. Its `process()` is decorated with `@cmdutils.aitool`, the same opt-in the AI
   analyst uses.
2. It passes `MCP.modules` and `MCP.blocked_modules` in the config. An empty
   `modules` list means every decorated module.
3. It is not on the fixed list in `matterbot_mcp.py` of modules that are never
   exposed: those that use the Mattermost connection and those that start
   subprocesses.

A module that is not exposed is not imported by the server, so its dependencies
do not have to be installed and its code does not run.

## A shared server: HTTP and keys

```
python3 matterbot_mcp.py --http
```

The server listens on `MCP.host` and `MCP.port` (`127.0.0.1:8765`) at `/mcp`.
It speaks plain HTTP, so put it behind the reverse proxy that already
terminates TLS for Mattermost, and expose it only to where the clients run.

### Keys

A client sends its key with every request, as `Authorization: Bearer <key>`. A
request without a valid key gets a 401 and reaches nothing.

A key has:

| | |
|---|---|
| Name | Who holds it: a person, a team, an agent. It appears in the log and in the usage view. |
| Modules | The modules it may call: named one by one, or a group (`all`, `free`, `paid`). The holder sees no other tools. |
| Budget | Calls per hour and per day, over all its modules together. |
| Expiry | Optional, in days. |
| Bot | `bot=yes` marks the key of MatterBot's own AI analyst. See below. |

Bot admins (`Matterbot.botadmins`) manage keys in a direct message to the bot:

```
@mcp issue soc-agent modules=crtsh,abuseipdb per_day=200 expires=90
@mcp issue intern modules=free
@mcp issue analyst modules=free,shodan
@mcp list
@mcp usage
@mcp usage soc-agent days=30
@mcp revoke soc-agent
```

`@help` lists `@mcp`, and `@help @mcp` shows these commands, in a direct
message, to whoever can use them there: a bot admin, or anyone if
[self-service](#letting-users-request-their-own-key) is on.

The same commands work without the bot, on the machine the server runs on:

```
python3 matterbot_mcp.py keys issue soc-agent modules=crtsh,abuseipdb per_day=200
python3 matterbot_mcp.py keys list
```

Instead of module names, `modules=` takes a group:

| Group | The key may call |
|---|---|
| `all` | Every module the server exposes. |
| `paid` | The exposed modules listed in `MCP.paid_modules`. |
| `free` | Every other exposed module. |

Groups and names can be combined: `modules=free,shodan`. You decide what is
paid: list those modules once in `MCP.paid_modules`. With that list empty,
`free` is the same as `all`.

A group is not a fixed list. The server works out what is in it on every call,
so a key issued for `free` also covers a module you add next month, and loses
one the moment you put it in `paid_modules` and restart the server. Name the
modules one by one for a key that must never gain anything.

Things to know:

- **A key is shown once,** in the answer to `issue`. Only its SHA-256 is
  stored, so nobody can look it up later, and reading the database does not
  give anyone a working key. If it is lost, revoke it and issue a new one. A
  key issued in Mattermost stays in that direct-message history: delete the
  message once the key has been handed over.
- **A key can only narrow.** It cannot be issued for a module the server does
  not expose, and a module the operator blocks later stops working for every
  key that names it.
- **Revoking works at once,** also for a client that is connected. So does
  expiry.
- **The holder needs no Mattermost account.** Nothing of Mattermost reaches
  this server: it holds no Mattermost token and no user's credentials.
- **A name is free again once its key is revoked or expired.** Its usage
  history stays under the name.

### Letting users request their own key

Off by default. With `MCP.self_service: True`, any Mattermost user can send the
bot a direct message:

```
@mcp key           get a key (replaces the one you had)
@mcp key status    what it may call, and when it was last used
@mcp key revoke    stop it working
```

- **The modules follow the channels.** A user's key may call a module only
  while that user is a member of a channel the module is bound to, which is
  the rule for commands in a direct message to the bot. `!bind` and `!unbind`
  therefore decide MCP access too. The user cannot choose modules or a budget.
- **A module bound to `any`** is open to every user's key.
- **MatterBot keeps the list current.** Every `self_service_refresh` seconds
  (300) it looks up channel membership for everyone who holds such a key.
  Leaving a channel, or an `!unbind`, takes effect at the next check. A
  deactivated user's key opens nothing.
- **The MCP server still holds no Mattermost credential.** It reads the list
  MatterBot last wrote. If MatterBot is stopped, or cannot reach Mattermost,
  that list is trusted for `self_service_grant` seconds (900) and then the key
  opens nothing until a check succeeds. Keys issued by an admin are not
  affected.
- **One key per user,** named `user.<username>`, with the default budget
  (`key_per_hour`, `key_per_day`) and lifetime (`key_expires_days`). Admins see
  these keys in `@mcp list` and `@mcp usage` and can revoke them by name.
- **Lookups in their channels.** With `Modules.seen` on, MatterBot also writes
  which channels each such key's owner is in, among those with recorded
  lookups, so that `seen_before` shows that person the lookups of their
  channels. It follows the same checks and the same expiry as the modules.
- **MatterBot has to be running** for this, **and use the same
  `Modules.statefile` as the server**: the server reads the keys, and what each
  may use, from that file. The key commands on the command line are for
  admin-issued keys only.

Leave it off if every key should be handed out by an admin.

### Budgets and your API quota

Three limits apply to a call that comes with a key, in this order:

1. **The cache.** A lookup that was answered in the last 15 minutes is returned
   from the cache and costs nothing: it is not taken from the key's budget.
2. **The module's `RATELIMIT`,** if you set one (see "Rate limits and the cache"
   in [OPERATIONS.md](OPERATIONS.md)). Keys together may use only a part of it,
   `MCP.quota_share`, half by default. The rest stays for commands typed in
   Mattermost, so an agent cannot leave the channel with nothing.
3. **The key's own budget.**

A call that any of these refuses is not made and not counted. The client gets
an error result that says which limit it was and when to try again.

`@mcp usage` shows calls, cache hits and refusals per key and module. That is
the view on who is spending which API.

### Connect a client with a key

Claude Code:

```
claude mcp add --transport http matterbot https://mcp.example.org/mcp \
  --header "Authorization: Bearer mbk_..."
```

Clients configured with JSON:

```json
{
  "mcpServers": {
    "matterbot": {
      "type": "http",
      "url": "https://mcp.example.org/mcp",
      "headers": { "Authorization": "Bearer mbk_..." }
    }
  }
}
```

A client that can only sign in through a browser (OAuth) and cannot send a
fixed header cannot connect.

A lookup is answered on the request that asked for it, and a slow source can
take up to `MCP.timeout` (30 seconds). A client you write yourself needs an
HTTP read timeout longer than that.

## The AI analyst as a client

By default the bot's AI analyst (`@ai`) runs the modules itself, in the bot's
process. With `AI.tools: "mcp"` it asks an MCP server instead:

```yaml
AI:
  tools: "mcp"
  mcp_url: "https://mcp.example.org/mcp"
  mcp_key: "mbk_..."
```

Issue the key like any other, for the modules the AI should have, with
`bot=yes`:

```
@mcp issue ai-analyst modules=crtsh,abuseipdb,ipinfo per_hour=200 per_day=2000 bot=yes
```

With `Modules.seen` on, the server records the lookups made with each key
([Who looked before](OPERATIONS.md#who-looked-before-seen)). It does not record
those of a `bot=yes` key: the bot records its analyst's lookups itself, with
the person who asked and the channel, which the server never sees. Without
`bot=yes` they are recorded twice, once under the key and once by the bot.

What changes:

- **The lookups run in the MCP server.** That can be on another host, so the
  API keys in `commands/<module>/settings.py` need to exist only there. The bot
  still needs the `commands/` tree itself: the tool descriptions and the
  indicator types come from it.
- **The AI has the modules that both sides allow:** marked `@cmdutils.aitool`
  and passing `AI.modules`/`AI.blocked_modules` in the bot, and on the key's
  list in the server. The bot asks the server for its list when a question
  comes in, at most once every five minutes.
- **The key's budget and the server's limits apply** to the AI, next to
  `AI.max_tool_calls_per_turn` and `per_thread`.
- **The bot needs the MCP SDK:** `pip install -r requirements-mcp.txt`.

What does not change: who may ask, which indicators may be looked up (only
those a person put in the thread), the channel permissions, the call caps, and
the redaction of every result. Those are decided in the bot before a call
leaves it, and applied to the answer when it comes back.

The MCP server's log shows these calls under the key's name, not under the
Mattermost user who asked. The bot's own log has the user.

If the server cannot be reached, the AI's lookups fail, or it has no tools at
all if the server has not answered since the bot started. The bot's log says
which.

## Configuration

The `MCP:` block in `config.yaml` (see `config.defaults.yaml`):

| Setting | Default | Meaning |
|---|---|---|
| `modules` | `[]` | Allow-list of modules. Empty means all decorated modules. |
| `blocked_modules` | `[]` | Modules to withhold. |
| `paid_modules` | `[]` | Modules that cost money to call. Decides what the key groups `paid` and `free` hold, and the same groups for `!bind` and `!unbind` in a channel. |
| `max_result_chars` | `4000` | Cap on one module's result. |
| `max_total_chars` | `16000` | Cap on one `ioc_lookup`, shared between its sources. |
| `max_query_chars` | `2048` | Longest indicator accepted. |
| `timeout` | `30` | Seconds to wait for one module. |
| `workers` | `8` | Module calls running at once. |
| `logfile` | `matterbot-mcp.log` | Where calls and refusals are logged. |

Only for `--http`:

| Setting | Default | Meaning |
|---|---|---|
| `host` | `127.0.0.1` | Address to listen on. |
| `port` | `8765` | Port to listen on. |
| `path` | `/mcp` | Path of the endpoint. |
| `allowed_hosts` | `[]` | `Host` headers to accept, e.g. `["mcp.example.org"]`. Empty accepts any. |
| `quota_share` | `0.5` | Part of each module's `RATELIMIT` that all keys together may use. `1` reserves nothing for Mattermost. |
| `key_per_hour` | `60` | Budget of a key issued without `per_hour=`. |
| `key_per_day` | `500` | Budget of a key issued without `per_day=`. |
| `key_expires_days` | `0` | Lifetime of a key issued without `expires=`. `0` means it does not expire. |
| `self_service` | `False` | Let Mattermost users request their own key with `@mcp key`. |
| `self_service_refresh` | `300` | Seconds between MatterBot's checks of channel membership for those keys. |
| `self_service_grant` | `900` | Seconds the MCP server trusts a check. Keep it well above the refresh time. |

Keys are stored in `Modules.statefile`, next to the call counters. `--http`
does not start without it.

## What to know before you use it

- **Results are third-party data.** WHOIS fields, certificate names and the like
  are written by whoever registered them. Credentials and forged conversation
  markers are stripped from every result, but a client should still treat the
  text as data.
- **There is no indicator approval.** In Mattermost the AI analyst may only look
  up indicators a person put in the thread. An MCP client decides for itself. A
  client that has been talked into it could put data into a lookup, for example
  as a made-up domain name, and so send it to a third-party API. Every exposed
  module is a read-only lookup, so that is the limit of what it can do.
- **Every call spends your API quota,** unless it is answered from the cache.
  The limits you set per module count calls from MatterBot and from this server
  together. See "Rate limits and the cache" in [OPERATIONS.md](OPERATIONS.md).
- **Everything is logged.** Each call and each refusal goes to the log file with
  the module, the argument and, over HTTP, the name of the key.
- **File uploads are not returned.** Modules that attach files in Mattermost
  return only their text here: Shodan's or Censys's JSON, a sample or a CSV of
  a search stays in Mattermost.
