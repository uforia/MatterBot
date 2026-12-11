Contributing is simple! Everything is welcome, whether it's a new feature, improvement, style comment, etc.

Just do one or more of the following:

- Request the feature directly
- Open an issue
- Send a pull request

If you send a pull request, please run the test suite first. It is stdlib-only (no
third-party dependencies needed) and also runs in CI on every PR:

```
python3 -m unittest discover -s tests -v
python3 feed_audit.py --check   # static load-contract check for feed modules
```

If you add a command module that calls an HTTP API, please also add
`tests/fixtures/commands/<module>.json`: one real answer from the API, recorded with
a public test value (never an indicator from your own work):

```
{"query": "8.8.8.8", "answer": {...}}
```

`tests/test_command_output_safety.py` then checks that text from the API cannot
post mentions, links or extra table rows to the channel, that a failed or empty
answer reads as a failed lookup, that the API key stays out of URLs, and that the
module only looks up the indicator types it declares.

Two more things for a command module, both optional:

- If the API allows only so many calls, declare it in the module's `defaults.py`
  (`RATELIMIT = {'per_minute': 4, 'per_day': 500}`), and raise
  `cmdutils.RateLimited(retry_after)` when the API answers that the limit is reached
  (HTTP 429). MatterBot then stops calling the module in time, and says so. See
  "Rate limits and the cache" in `docs/COMMANDS.md`. Please name the source of the
  numbers in the pull request: a default that is too low refuses calls for people on
  a bigger plan.
- `@cmdutils.aitool` on `process()` offers the module to the AI analyst and, since
  the MCP server exists, to MCP clients too (`docs/MCP.md`). Only mark a module that
  is a read-only lookup of one indicator, does not use the Mattermost connection
  (`conn`) and does not start other programs.

TIA! -- A. Eijkhoudt
