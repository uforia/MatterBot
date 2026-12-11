# MatterBot as an MCP server

`matterbot_mcp.py` serves MatterBot's lookup modules to MCP clients such as
Claude Code, Claude Desktop, Cursor or your own agent. The client starts the
program and talks to it over stdin/stdout. Mattermost is not involved: the
server runs with or without the bot.

This is the local, single-user form. There is no key, no login and no network
listener: whoever can start the process can use it, with the API keys in your
`commands/<module>/settings.py` files.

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

Every lookup takes one argument, `query`: an IP or IPv6 address, a CIDR range, a
domain, a URL, or a file hash. Defanged indicators (`8.8.8[.]8`, `hxxps://`) are
accepted. Anything that is not an indicator is refused before a module sees it.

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

## Configuration

The `MCP:` block in `config.yaml` (see `config.defaults.yaml`):

| Setting | Default | Meaning |
|---|---|---|
| `modules` | `[]` | Allow-list of modules. Empty means all decorated modules. |
| `blocked_modules` | `[]` | Modules to withhold. |
| `max_result_chars` | `4000` | Cap on one module's result. |
| `max_total_chars` | `16000` | Cap on one `ioc_lookup`, shared between its sources. |
| `max_query_chars` | `2048` | Longest indicator accepted. |
| `timeout` | `30` | Seconds to wait for one module. |
| `workers` | `8` | Module calls running at once. |
| `logfile` | `matterbot-mcp.log` | Where calls and refusals are logged. |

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
  together. See "Rate limits and the cache" in [COMMANDS.md](COMMANDS.md).
- **Everything is logged.** Each call and each refusal goes to the log file with
  the module and the argument.
- **File uploads are not returned.** Modules that attach files in Mattermost
  return only their text here. None of the modules exposed today attach files.
