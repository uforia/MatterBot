# Structured command output

A command module returns data instead of a finished Markdown message, and the
framework renders it. Tracking issue: #348; the idea is TTycho's (#27). This
page is the contract: the shape, and what the renderer does with it. How to
write a module that returns it is in [MODULES.md](MODULES.md), and what each
module shows is in the docstring of its `command.py`.

Both shapes are accepted. Most modules return the structured one; an older
module that still renders its own message keeps working:

```python
return {'messages': [{'text': '...'}]}                  # legacy: the module renders
return {'source': '...', 'responses': [...]}            # structured: the framework renders
```

A result is structured when it has a `responses` key.

## The shape

```python
{
    'source': 'NetAPI compromised check',       # required, shown as the first line
    'responses': [                              # required, one or more sections
        {
            'paragraph': 'Section heading',     # optional
            'preamble': 'Markdown from the module, before the data',   # optional
            'records': [                        # optional
                {'fields': [
                    {'name': 'Matched', 'value': 'example.com', 'stixtype': 'domain-name'},
                    {'name': 'Reason', 'value': 'phishing', 'group': 'Verdict'},   # 'group' optional
                ]},
            ],
            'render': 'kv',                     # optional: 'table', 'list' or 'kv'
            'tone': 'danger',                   # optional: 'danger', 'warning' or 'good'
            'raw_markdown': '...',              # optional, after the data
        },
    ],
    'uploads': [{'filename': 'report.pdf', 'bytes': b'...'}],   # optional
}
```

A section needs at least one of `records`, `preamble` and `raw_markdown`.
Unknown keys are ignored.

### How records are rendered

| `render` | Result | Chosen when `render` is absent |
| :- | :- | :- |
| `kv` | one two-column table, a row per field of every record | there is one record |
| `table` | a column per field name, a row per record | several records with the same field names |
| `list` | a bullet per field, a blank line between records | several records with different field names |

`'render': 'table'` with records of different field names is refused.

### `group`

A field's `group` starts a block within a `kv` section, as on
TTycho's cards: a header row (`***DNS***`) in the text, a full-width field with
the group's name in the card. The header comes again wherever the group changes.
Fields without a group go first; one after a grouped field is refused, because
it would land under that group's header. A `table` or `list` section shows no
groups.

### Who wrote a string decides how it is rendered

| String | Treated as | Rendered |
| :- | :- | :- |
| a field's `value` | data, usually an API's answer | `str()` of it inside a code span, line breaks turned into spaces; empty becomes `-`. In the text, backticks are removed and `\|` becomes `¦`, as a table cell needs. In a card, it is shown as sent: the code span opens with one backtick more than the longest run in the value |
| `source`, `paragraph`, a field's `name` and `group` | Markdown the module wrote | as it is, on one line |
| `preamble`, `raw_markdown` | Markdown the module wrote | as it is |
| the `value` of a field typed `x-mb:markdown` | Markdown the module wrote | as it is, on one line, `\|` turned into `/` |

So text from an API goes in a field `value` and nowhere else, unless the module
has validated it (`commands/netapi/command.py` does that for its list link).
`tests/test_command_output_safety.py` rule R1 checks this per module, on the
rendered message.

### `stixtype`

| `stixtype` | Effect |
| :- | :- |
| `ipv4-addr`, `ipv6-addr`, `domain-name` | first `.` becomes `[.]` |
| `url` | `http` becomes `hxxp`, first `.` becomes `[.]` |
| `x-mb:markdown` | the value is the module's Markdown, see above |
| anything else, or absent | none; it is kept for later consumers of the data |

## Cards

The channel shows a structured result as a card (a Mattermost message
attachment). `Matterbot.cards: False` brings back the Markdown table; a config
without the setting gets cards. `Matterbot.help_cards: False` does the same for the two
answers that list every module, `!help` without a command and `!map`, and leaves the rest
as cards (lookups, `!help <command>`, `!map status`): Mattermost cuts off a
card that is too long, and these lists grow with the number of modules. Only the channel changes: the AI analyst, the MCP server and the lookup cache
read the text, which is the same either way.

| Part of the result | In the card |
| :- | :- |
| `source` and the first section's `preamble` | the post's message, above the card |
| each section | one attachment |
| a section rendered as `kv` | the attachment's fields; two side by side when both values are at most 28 characters; a full-width field named after the group where a `group` starts |
| a section rendered as `table` or `list` | one line per record in the attachment's text, its fields side by side; a card never holds a table |
| `paragraph` | the attachment's title |
| `tone` | the colour of the left border: `danger` red, `warning` amber, `good` green; absent is Mattermost's default |
| `uploads` | files on the post, as before; past 10, the most one post can carry, the rest on posts of their own, 10 each |

- The message keeps the source and the first preamble because Mattermost does
  not search attachments. A lookup stays findable by its indicator when the
  module names it in that preamble.
- Mattermost renders Markdown and mentions in an attachment, so data stays
  inside a code span there too. A card holds no table, so a value keeps its
  pipes and backticks: a command reads as it was sent.
  `tests/test_command_output_safety.py` judges every string of the card with
  the same rules as the text.
- `tone` says how the result reads, and only the module knows that. `netapi`
  sets it from its verdict.
- `!help` and `!map` answer in the same shape, built in `matterbot_help.py`.
  `!help` alone: a card of what to type first and the modules here with their
  binds, a section for each group of `matterbot_help.GROUPS` (what a module is
  asked about: IP addresses, domains, vulnerabilities, ...); with a command, one
  post with a section for every module it reaches.
  `!map`: every module here with its binds and what it does, under a header for
  its group, and for a bot admin the modules not bound here. A new module is
  added to a group in `GROUPS`; one that is not there is listed under `Other`. `!map status` (`matterbot_admin.status_result()`):
  the counts, then the modules that could not be imported and those that need
  attention, one row each.

## Where it happens

`matterbot_structured.to_legacy()` turns a structured result into the legacy
shape, with the card as an extra `card` key on the message (`render_card()`). `matterbot_core.CommandRunner.run()` calls it on every result, so the
channel, the AI analyst, the MCP server and the lookup cache all receive
`messages` and none of them knows about the structured shape.

A structured result that is malformed raises `MalformedResponse`: the channel
gets the module-error reply, the analyst and MCP clients get "the lookup failed
with an internal error", and the shape error is in the log.
`matterbot_structured.validate_structured()` returns the list of errors.

## Decisions

Where the implementation departs from the first proposal (`PR27-STRUCTURED-OUTPUT-PROPOSAL.md`,
now only in git history), and why:

- **The renderer is not in `matterbot.py`.** That file cannot be imported by the
  dependency-free test run, and the analyst and the MCP server do not go through
  it. `CommandRunner.run()` is the one place all callers share.
- **No `thread` key.** Replies to a command are already posted in the thread of
  the post that asked (`handle_post`), so there is nothing to switch on.
- **A `group` on a field, not a `category` on a record.** A card shows one
  record's fields, so the block a field belongs to is the field's own property;
  TTycho's cards put a header where the category changes, and `group` does the
  same. **No `details` link on a field:** a link outside a code span has to be
  validated per vendor, which a generic renderer cannot do. A module that needs
  a link validates it and uses `x-mb:markdown`.
- **One record renders as `kv` by default**, not as a list: a single lookup
  result is the most common module output and reads better as a table.
- **`x-mb:markdown` replaces the per-type presentation cases** (`x-mb:confidence`
  and the like): one explicit "the module wrote this" type instead of several
  types that each skip the code span.
- **The first ported module is `netapi`, not `cyberthreat`.** A port ships a
  recorded real answer; `netapi` already had one. `cyberthreat` needs an API key
  to record one, and it imports `tldextract`, which the CI run did not install
  then (it does now).
