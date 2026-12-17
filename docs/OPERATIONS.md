# MatterBot — Running the commands

[← Back to README](../README.md)

What an operator sets once for all command modules: how often each API may be
called, how long an answer is reused, and whether lookups are remembered. The
commands themselves are in [COMMANDS.md](COMMANDS.md).

## Rate limits and the cache

Most of the APIs behind the commands allow only so many calls. MatterBot can
keep count, so that a module stops being called when its limit is used up
instead of every further call being refused by the API. Nothing is limited
until you say so: a module without a `RATELIMIT` is called as often as it is
asked.

**Set a limit** in `commands/<module>/settings.py`, to match your plan:

```python
RATELIMIT = {'per_minute': 4, 'per_day': 500}
```

- Use `per_minute`, `per_hour` and `per_day`, alone or together. Each is a
  sliding window: `per_day` means any 24 hours.
- A call over the limit is not made. The person or the AI is told so, and when
  to try again. Calls are not queued.
- A module that picks one of several API keys per call gives the limit of one
  key and the number of keys: `{'per_minute': 4, 'keys': 3}`.
- A module author can put a default in `defaults.py`; `settings.py` wins.

**When the API refuses anyway**, for example because the same key is used
somewhere else, a module can say so by raising `cmdutils.RateLimited`:

```python
if response.status_code == 429:
    raise cmdutils.RateLimited(response.headers.get('Retry-After'))
```

MatterBot then leaves the module alone for that long (a minute if the API gave
no time) and tells callers why.

**The cache.** When the AI analyst or an MCP client looks an indicator up in a
module, and that module already answered for the same indicator in the last 15
minutes, the earlier answer is reused and no call is made. The answer says how
old it is.

- A command typed in a channel is never answered from the cache: it always
  runs. Its answer is kept, so an `@ai` question about the same indicator
  afterwards does not spend a second call.
- Only results are kept. A short notice such as "not configured" or "an error
  occurred" is not.
- `Modules.cache_seconds` in `config.yaml` sets the time for all modules;
  `CACHE_SECONDS` in a module's `defaults.py` or `settings.py` sets it for one.
  `0` switches it off.

**Where the counts live.** In one SQLite file, `Modules.statefile` in
`config.yaml` (`matterbot-state.db` by default). MatterBot and the MCP server
both use it, which is what makes them count together. It holds call times per
module and the cached answers, with credentials stripped. If the file cannot be
written, lookups carry on without limits and the log says so. Set `statefile`
to `""` to switch limits and cache off.

## Who looked before (`@seen`)

```
@seen 185.196.9[.]74
```

MatterBot can keep a record of which indicators people looked up, so that a
lookup can answer "has anyone looked at this before?". The answer lists each
earlier lookup, newest first: when, in which channel, with which command, how
many sources it asked and how many had something, and a link to the post that
asked. "Had data" means a source returned something, not that the indicator is
malicious.

It is switched on in the `Modules:` block, next to the state file it lives in:

```yaml
Modules:
  statefile: "matterbot-state.db"
  seen: True
  seen_days: 90
  seen_names: False
```

Left out, nothing is recorded: an existing `config.yaml` keeps working as it
did, and `@seen` says that recording is off.

**What is a record.** One lookup of one indicator: a command typed in a channel
(`@ioc 185.196.9[.]74` that ran 30 modules is one record), the AI analyst
answering one post (all its lookups of that indicator for that post are one
record), or one call of an MCP client. Only an indicator counts: a value that
`@ioc` would not recognise, such as `@lolbas certutil`, is not recorded. A
lookup is recorded whatever came back, also when nothing did: someone still
looked. The record holds the indicator, the command, the time, the channel, the
post that asked, the key's name for an MCP call, and each module's outcome
(`ok`, `empty`, `cached`, `limited`, `timeout`, `error`). It does not hold what
the modules said: that stays in the thread.

**Who sees what.**

- A lookup made in a channel is seen by the members of that channel. `@seen`
  in a channel answers with that channel's lookups only, because whatever it
  posts there every member reads. In a direct message to the bot it answers
  from every channel you are a member of; the bot asks Mattermost about each
  channel that has a lookup of that indicator. If the bot has left a channel it
  cannot ask, and that channel's lookups are shown to nobody.
- A lookup made over MCP has no channel. It is seen in a direct message by the
  person whose own key (`user.<name>`) made it, and with `seen_names` on by
  everyone.
- Over MCP, the `seen_before` tool answers the same question for a key: its
  own MCP lookups, every MCP lookup with `seen_names` on, and for a person's
  own key (`user.<name>`) the lookups made in the channels that person is in.
  The MCP server cannot ask Mattermost who is in a channel, so MatterBot works
  that out for each such key and writes it next to the key's modules, every
  `MCP.self_service_refresh` seconds (see [MCP.md](MCP.md#letting-users-request-their-own-key)).
  Joining or leaving a channel takes effect at the next check; a key that has
  not been checked for `MCP.self_service_grant` seconds sees no channel's
  lookups. A key issued by an admin belongs to no Mattermost user, and never
  sees a lookup made in a channel.
- The AI analyst is told of earlier lookups of the indicators in its thread,
  made in the same channel but outside that thread, and says so in its answer
  when there were any. It is told when and with which command, not what was
  found.

**Naming people (`seen_names`).** Off, a record does not say who looked: the
link to the post shows it to those who may open that post. On, a record also
keeps the Mattermost user and their username, and `@seen` and `seen_before`
show who looked. That is for a server
where everyone may see who looked up what, such as an invite-only server with
pseudonymous accounts. On a server where people use their real names it is a
log of each person's lookups, which a privacy officer or works council may want
to review first. Turning it off removes the names already kept the next time
MatterBot starts.

**How long.** `seen_days` (90 by default). Each new record deletes those older
than that; a search already leaves them out.

**With an MCP server.** A server with keys (`--http`) records the lookups of
each key in the same file, if MatterBot marked that file as its own: the bot
does so when it starts with `seen: True`. A server whose `statefile` is another
file, for instance on another host, records nothing and logs why, since
neither side would ever see the other's lookups. The key of the bot's own AI
analyst is issued with `bot=yes` (see [MCP.md](MCP.md#keys)): the server does
not record its calls, because the bot records them itself, with the person
and the channel. Lookups over stdio, with no key, are not recorded, and a
server over stdio offers no `seen_before`. Nor does a server whose file
MatterBot has not marked: there, "nobody looked" would be a wrong answer, not
an empty one. The links to posts in a `seen_before` answer are those MatterBot
wrote into the file when it started (`Matterbot.siteurl`, or the connection
settings).
