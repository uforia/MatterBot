<!--
First line: what this PR belongs to, when it belongs to something.
  Part of #N.   Follow-up to #N. <what was seen after deploy>   Closes #N.
A standalone fix starts with ## Problem.
-->

## Problem

<!--
What main does wrong, at a named commit: "On main (<sha>), ...".
Show the evidence in a code block: the log line, the reply in the channel,
the answer the module got. Several problems: one bullet each, with a bold lead-in.
-->

## Fix

<!--
One bullet per behaviour change, with a bold lead-in. Say what did not change
when a reviewer could expect it to ("Not changed: ...", "Out of scope: ...").
-->

- ****

## Testing

<!--
A PR that is part of or follows up another, or closes an issue: the suite on
main and on this branch, on a checkout of the tracked files.

```
main (<sha>):  python -m unittest discover -s tests  →  Ran N tests, OK (skipped=K)
this branch:   python -m unittest discover -s tests  →  Ran N tests, OK (skipped=K)
```

Then one bullet each, with a bold lead-in:
- **New tests**, `tests/<file>`, `<class>`: what they cover, as a nested list.
- **They fail on main** and pass here.
- **Fixtures:** what changed; each field that does not reach the reply is in `unreached`.
- **Safety harness** with each fixture: its findings. No command module or fixture
  changed: "`tests/test_command_output_safety.py` runs in the suite and passes."
- **Mutation check:** the unchanged copy passes, and each of N mutants fails: a nested list.
- **`render_audit.py`:** before → after, or "unchanged, a / b / c / d".
- **`ruff check`** on the changed files: clean.

A standalone fix: plain bullets of what was run and what it returned,
`command` → result.
-->

Not verified: <!-- what was not checked, and how to check it after deploy: the command in the channel and what it should show. One line, or a list. -->
