# MatterBot — Writing a command module

[← Back to README](../README.md)

A command module is a folder under `commands/` with a `command.py` and a
`defaults.py`. `matterbot.py` finds it at start-up, listens for its binds and
calls its `process()`. This page is for a module that looks something up in an
API and reports what it found, which is what nearly all of them do. For a feed
module, see [Adding a feed](FEEDS.md#adding-a-feed).

## Start from the example

Copy `commands/example/` to `commands/<module>/`. Its `command.py` explains the
parts every module has: the binds and channels, the `HELP` dictionary, the
settings loader and the parameters of `process()`.

- `defaults.py` holds the settings with placeholder values; an operator's own
  `settings.py` next to it overrides them. Keys, tokens and internal addresses
  go in `settings.py`, which is not in the repository.
- Start `command.py` with a docstring that says what the reply shows: which
  records, in which groups, what is a link and why it is safe, what sets the
  colour. `commands/netapi/command.py` and `commands/shodan/command.py` show the
  short and the long of it. That docstring is the module's documentation.

## Return data, not Markdown

What an API answers is text someone else wrote: WHOIS fields, page titles,
file names, tags, comments. Mattermost renders Markdown, so such text placed
in a message as it is can close a code span, add a table row, post a heading
or a link, or mention `@channel` under the bot's name, in a channel where
analysts trust what the bot says.

So a module does not build the message. It returns the data, and the framework
renders it:

```python
return {
    'source': 'Example lookup',
    'responses': [{
        'records': [{'fields': [
            {'name': 'Matched', 'value': answer['domain'], 'stixtype': 'domain-name'},
            {'name': 'Reason', 'value': answer['reason']},
        ]}],
        'tone': 'danger',
    }],
}
```

The full shape, how records become a table, a list or a card, and what
`stixtype`, `group` and `tone` do, is in
[structured-output.md](structured-output.md). The rules for a module:

1. **Every value from the API goes in a field `value`, and nowhere else.** The
   renderer puts it in a code span and defangs addresses, domains and URLs by
   their `stixtype`. Do no escaping or defanging of your own.
2. **`source`, `paragraph`, a field's `name` and `group`, `preamble` and
   `raw_markdown` are yours.** They are rendered as Markdown, so nothing from
   the API goes into them unless the module has validated it.
3. **A link is built, not passed on.** Check the id or the address first
   (digits only, a known host and path, a plain web address), build the link
   from it, and give the field the type `x-mb:markdown`. `netapi`, `urlscan`
   and `icij` do this.
4. **A flag next to a country** is the module's Markdown too:
   `cmdutils.country_field()` builds the field, with the flag only when the
   code is two letters and the name cannot leave its code span.
5. **`tone` is the module's reading** of the result (`danger`, `warning`,
   `good`), from the source's own verdict or documented thresholds. Leave it
   out when the source does not say.
6. **Error and usage replies can stay `{'messages': [{'text': ...}]}`.** A
   failure of one section of several (one hostname, one endpoint) can be that
   section's `preamble`. To post nothing, return `{'messages': []}`.

Modules to read for a shape like yours:

| Module | Shows |
| :- | :- |
| `netapi` | one record, a verdict, a validated link |
| `crtsh` | several records as a table |
| `virustotal` | fields in groups, a second request that may fail on its own, an upload |
| `shodan` | a record and a table in one reply, searches, the API's JSON attached |
| `openmeasures` | several requests at once, one that fails costing only its own part |

## Say which indicators it takes

```python
@cmdutils.handles(cmdutils.IP, cmdutils.IPV6)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
```

- `@cmdutils.handles(...)` names the indicator types the module looks up. `@ioc`,
  the AI analyst and the MCP server send it nothing else.
- `@cmdutils.aitool` offers the module to the AI analyst and to MCP clients
  ([AI.md](AI.md#choosing-which-modules-the-ai-can-use), [MCP.md](MCP.md)).
  Only mark a module that is a read-only lookup of one indicator, does not use
  the Mattermost connection (`conn`) and does not start other programs.

## Rate limits

If the API allows only so many calls, declare it in `defaults.py`
(`RATELIMIT = {'per_minute': 4, 'per_day': 500}`) and raise
`cmdutils.RateLimited(retry_after)` when the API answers that the limit is
reached (HTTP 429). MatterBot then stops calling the module in time, and says
so. [Rate limits and the cache](OPERATIONS.md#rate-limits-and-the-cache)
explains both. Name the source of the numbers in the pull request: a default
that is too low refuses calls for people on a bigger plan.

## Tests

The test suite is stdlib-only and runs in CI on every pull request:

```
python3 -m unittest discover -s tests -v
```

**A recorded answer.** Add `tests/fixtures/commands/<module>.json`: one real
answer from the API, recorded with a public test value, never an indicator from
your own work:

```
{"query": "8.8.8.8", "answer": {...}}
```

`tests/test_command_output_safety.py` then checks the rendered message and the
card: that text from the API cannot post mentions, links or extra table rows,
that a failed or empty answer reads as a failed lookup, that the API key stays
out of URLs, and that the module only looks up the indicator types it declares.

- **No indicator from a source that lists bad infrastructure goes into this
  repository.** In its recorded answer, replace the addresses, domains, host
  names and URLs it lists with `<REDACTED>`, and use a value reserved for
  documentation as the query (`192.0.2.1`, `example.com`), as `cyberthreat`
  does.
- The harness answers every request of a lookup with that one answer, so for a
  module that asks several endpoints it covers one endpoint's shape. The others
  are safe for the same reason, as long as every API value is a field `value`;
  cover their parsing in the module's own tests.
- A module that answers only part of a type keeps its recorded answers in
  `tests/fixtures/<module>/` instead, listed in `MODULE_FIXTURES` in
  `tests/test_command_render.py`, which checks them for text that leaves its
  place. `onionlookup` is one: it declares domains and URLs so that `@ioc`
  sends it onion addresses, and the harness would ask it about `example.com`.
- A package a module imports that loads `requests` itself when it is imported
  (`tldextract`) is in `PRELOADED` in `tests/test_command_output_safety.py`, so
  the harness loads it before it fakes `requests`. CI installs it
  (`.github/workflows/tests.yml`); to run the tests locally, install it too
  (`pip install tldextract`).

**The module's own tests** read the rendered text:
`to_legacy(result)['messages'][0]['text']` (`matterbot_structured.to_legacy`).

## Modules that still build their own message

Older modules return `{'messages': [...]}` with Markdown they made themselves.
They keep working. To list them:

```
grep -LE "['\"]responses['\"]" commands/*/command.py
```

Moving one over is the rules above, plus removing its own `_cell()` or
`stripchars` escaping and its defanging, and adapting its tests to the
rendered text.

Until then, such a module has to keep API text in its place by itself.
`python3 render_audit.py --module <module>` reads the module's source and
lists every place where it puts a value into its message: in a code span, a
code block, a table cell, a quote, a heading, a link or plain text, and
whether the value is escaped for that place first. `matterbot_formatting.py`
has the helpers (`sanitize_inline`, `sanitize_block`, `sanitize_blockquote`,
`sanitize_heading_echo`). It is a list to read, not a verdict: it cannot tell
an API's text from the user's own query, and a value it calls `exposed`
(outside a code span) may be a number the module made itself.
