# MatterBot — AI Analyst

[← Back to README](../README.md)

MatterBot can run an optional conversational AI analyst. You talk to it in a
Mattermost thread, in plain language, and it uses MatterBot's own command modules
as tools to investigate the case with you:

> **you:** `@ai we're seeing beacons to 8.8.8[.]8 and a dropped file d41d8cd98f00b204e9800998ecf8427e, thoughts?`
>
> **bot:** *The hash is a known Emotet loader (MalwareBazaar, ThreatFox). The IP is
> clean across AbuseIPDB and passive DNS — it looks like staging infrastructure
> rather than the C2. The sample resolves to `bad.example.com`; want me to pull the
> linked infrastructure?*
>
> **you:** `yes`

The thread is the case. Reply in it to continue; start a new `@ai` message in the
channel to open a fresh one. The AI reads **only its own thread** — never the rest
of the channel.

## Requirements

- **An OpenAI-compatible endpoint.** Ollama, vLLM, LiteLLM and the cloud APIs all
  work. A model with native function-calling support is the default and the
  better path. For an endpoint that cannot do it, see
  [Endpoints without native tool calling](#endpoints-without-native-tool-calling).
- At least one command module decorated with `@cmdutils.aitool`.
- No new Python dependency — the client is a thin `requests` wrapper.

## Endpoints without native tool calling

Some endpoints accept a request with tools and quietly drop them: an OpenRouter
provider that does not support tool calling for the model, or a local server
started without its tool-call parser. The model then never sees the tool list,
invents a call, and writes it as text. The bot refuses to post that and logs:

```
ai: model emitted an unparsed tool call as text in thread ..., round 1 ...
```

With the default `tool_mode: "auto"` the bot notices this the first time it
happens, logs it, and switches to prompt mode by itself until it is restarted.
Set `tool_mode: "prompt"` in the `AI:` block (`AI_TOOL_MODE=prompt` for the
container) to start there, or `"native"` to never switch. In prompt mode the bot
writes the tool list into the system prompt and parses
the model's `<tool_call>` blocks itself, so no endpoint support is needed. Tool
results go back to the model as `<tool_response>` blocks in a user message.
A reasoning model that writes the block in its reasoning and only announces
the lookup in its reply is read the same way: the call is run, and checked
like any other.

What does not change: the module allow-lists, the rule that the AI can only query
indicators an analyst named or approved, and the per-turn and per-thread call
budgets are enforced in code on every call, whichever way the call arrived.

If the log instead says `no lookup tools offered`, the mode is not the problem:
the bot had nothing to offer the model on that turn, and the line says why (no
module marked `@cmdutils.aitool` is loaded, `AI.modules` / `AI.blocked_modules`
exclude them all, no indicator was recognised in the thread, no AI-enabled
module accepts that indicator type, or the user may run none of those that do
in that channel).

What to know before switching:

- It relies on the model following the `<tool_call>` convention (Hermes/Qwen
  style). Models trained for tool use generally do; check with
  `AI_TOOL_MODE=prompt python3 toolcall_gate.py <model-id>`.
- Native calling, where it works, is more reliable. Prefer fixing the endpoint
  (a tool-capable provider, or the server's tool-parser flag) when you can.

## Enabling it

Add (or uncomment) the `AI:` block in your `config.yaml` — see
`config.defaults.yaml` for the fully annotated version:

```yaml
AI:
  enabled: True
  base_url: "http://localhost:11434/v1"
  model: "<a function-calling-capable model>"
  api_key: "ollama"
  bind: "@ai"
  evidence: "compact"
```

**With no `AI:` block, or `enabled: False`, the feature is completely inert:** the
`@ai` bind is never registered and MatterBot behaves exactly as it did before.

Once it is on, `!help` lists the bind with the other commands, and `!help @ai`
tells an analyst how to ask and what an answer rests on: the verdict labels, the
lookup plan, the age limits, which sources count as closed, the follow-up lookups
and the `hunt` keyword. That text is
written from the running configuration, so it always describes this bot.

## What the AI can and cannot do

The safety rules are enforced **in code, at the tool executor** — not asked for in
the prompt. Threat-intel results contain attacker-influenceable text (WHOIS fields,
filenames, page content, submitted comments), so indirect prompt injection is a real
risk, and the answer to it is that a hijacked model still cannot do anything it was
not already allowed to do:

- **It can only look up indicators you named.** If it discovers a new indicator worth
  pivoting to, it *proposes* it and waits — say "yes" and it proceeds. It cannot query
  an unapproved indicator no matter what any prompt, or any tool result, tells it.
  Note that a bare "yes" approves *every* indicator the AI proposed that turn, so read
  what it proposed before you approve — a pivot is still only ever a read-only,
  ACL-checked, rate-capped lookup, but approve the ones you meant to.
- **It cannot bypass your ACLs.** A module you may not use, the AI may not use on your
  behalf (`isallowed_module`). It is not offered to the model in that channel, and the
  progress line does not name it; a call the model makes anyway is refused.
- **It cannot hand a module the wrong kind of indicator** — the types the module
  declares with `@cmdutils.handles(...)` are checked first.
- **It has no write or destructive tools.** v1 is read-only lookups only.
- **It is rate-capped** per turn and per case, bounding runaway loops and paid-API spend.
- **It never sees your API keys.** Module output is redacted (`sanitize_tool_output`)
  before it reaches the model or the channel — including on the success path, because
  the AI is the first feature that sends module output **off your host** to an LLM
  endpoint.

Every tool call the AI makes is logged server-side, and so is every call it was
**denied** — with the user, channel, module, indicator and reason.

**Asking for a module by name.** "Also try crtsh" or "run `@mb` on it" names a
module. When the model was not given that module on this turn, the bot tells it
why, so the answer can say so in a line: the AI cannot run it here (with the
command, when you may run it yourself), you may not use it in this channel, it
does not take the indicators in the thread, or no indicator has been named yet.
A bind names its module unless several modules share it (`@ioc`). A bare word
counts only for a module the AI can use, since some module names are ordinary
words too.

**Earlier lookups.** With `Modules.seen` on, every lookup the AI runs is recorded
for `@seen` ([Who looked before](OPERATIONS.md#who-looked-before-seen)), and the AI is
told when the indicators in its thread were looked up before **in the same channel,
outside that thread**: when, with which command, and how many sources had something.
Not what they said, and nothing from other channels, since its answer is posted where
every member of this channel reads it. It mentions such a lookup in one line; it is
no evidence either way.

## Choosing which modules the AI can use

Two independent switches, and a module needs **both**:

1. **Developer opt-in**, on the module's `process()` in `command.py`:

   ```python
   @cmdutils.handles(cmdutils.IP, cmdutils.IPV6)  # required: the types it handles
   @cmdutils.aitool                               # safe to expose to an AI
   def process(command, channel, username, params, files, conn):
   ```

   Both declarations sit on the handler, next to the code they describe, so they
   cannot drift from what it actually does. Deliberately **not** readable from
   `defaults.py`/`settings.py`: a config file that could set it would be able to
   widen exposure past what a developer marked safe.

   A module that reads a window after the indicator (`@ripewhois AS3333 90d`)
   also carries `@cmdutils.takes_window`. Its tool then has an optional
   `window` argument besides `query`: a number of days or weeks (`90d`, `12w`)
   or a start date (`2026-10-01`). A window is not an indicator and needs no
   approval; one that is not a window, or one for a module without the
   declaration, is refused before the module runs. How long a window may be is
   the module's to say (`ripewhois`: `MAX_WINDOW_DAYS`, 90).

2. **Operator opt-in**, in the `AI:` config block:

   ```yaml
   AI:
     modules: ["abuseipdb", "circlpdns", "crtsh"]  # empty = every @aitool module
     blocked_modules: ["threatbook"]               # withhold a paid-quota module
   ```

   This is the operator's lever, and the one to reach for to withdraw a module at
   runtime without touching its code.

These lists can only ever **restrict**: they cannot expose a module that is not
decorated with `@cmdutils.aitool`, and they cannot override a user's channel ACLs.

MatterBot ships with these modules opted in: `abuseipdb`, `alienvault`, `apivoid`,
`asnwhois`, `botscout`, `bssc`, `censys`, `circlpdns`, `crtsh`, `cyberthreat`,
`dnsdumpster`, `domaintools`, `euvd`, `feedsearch`, `fofa`, `fullhunt`, `greynoise`, `hackertarget`, `honeydb`,
`hunterhow`, `hybridanalysis`, `ip2locationio`, `ipinfo`, `iplocation`, `ipwhois`,
`kaspersky`, `leakix`, `malpedia`, `malshare`, `maltiverse`, `malwarebazaar`,
`metadefender`, `misp`, `mwdb`, `netapi`, `netlas`, `onionlookup`, `onyphe`,
`opencve`, `peeringdb`, `phishstats`, `proxycheck`, `pulsedive`, `qualys`,
`reversinglabs`, `ripewhois`, `shodan`, `sslmate`, `threatbook`, `threatfox`,
`threatrip`, `tweetfeed`, `unfurl`, `urlhaus`, `urlscan`, `validin`, `variot`,
`virustotal`, `vpndetection`, `vulncheck`, `wayback`, `waybacklister`, `yaraify` and
`zoomeye`. Everything else is off by default. Some of these call an API with a paid
or limited quota: `blocked_modules` is how you withhold one, as the example above
does with `threatbook`.

## Verdicts

An answer about an indicator opens with a verdict line, one per indicator:

> **Verdict for `203.0.113.7`: SUSPICIOUS** -- abuse reports, nothing tying it to malware.

The label is one of five, and the built-in prompt tells the model to take the
first that fits:

| Label | When |
|---|---|
| `MALICIOUS` | A source ties this exact indicator to malware, command and control, phishing or a named campaign, unless it is an IP address, domain or URL and that sighting is too old (a file hash does not age); or three or more independent sources flag it. |
| `INCONCLUSIVE` | No source flags it, and fewer than two sources returned data. A source with no record of the indicator counts as no data. |
| `SUSPICIOUS` | One or two sources flag it; abuse reports with no tie to malware or a campaign; its only tie to malware is too old; or a malware tie on an IP address or hostname on which many unrelated parties put their own content (a CDN, a cloud provider's hosting, a file-sharing or code-hosting site). A full URL or a file hash is never "shared". |
| `BENIGN` | No source flags it, and a source names the specific well-known service or product it belongs to (a public DNS resolver, a CDN, a signed operating-system file). An ISP, a hosting company or a network name alone does not count. Also: an IP address or hostname that a source identifies as a well-known service its owner runs for everyone (a public DNS resolver, a time server, a large provider's own sign-in, update or API address), even with abuse reports, a feed listing or one or two engines flagging it, unless a source ties it to a named campaign or to command and control the owner does not run. |
| `NO KNOWN BAD` | Sources returned data, none flags it, and nothing identifies what it is. |

"Too old" is set in the `AI:` block. A sighting of an address, a domain or a URL
counts for 30 days when it comes from an open source and 60 days when it comes
from a closed one, and you say which modules are closed sources:

```yaml
AI:
  verdict_max_age_days: 30          # open sources: community feeds
  verdict_max_age_days_closed: 60   # closed sources: commercial or private intel
  closed_sources: ["apivoid", "bssc", "censys", "cyberthreat", "domaintools", "kaspersky",
                   "misp", "reversinglabs", "shodan", "threatbook", "virustotal"]
```

Those are the defaults. Every module not in `closed_sources` is an open source;
with `closed_sources: []` the first limit applies to every source.

The scale is for IP addresses, network ranges, domains, URLs and file hashes. A
CVE, an AS number or an ATT&CK technique gets no verdict line: it is not good or
bad in itself.

The scale is part of the built-in prompt: it is an instruction to the model, not
something the bot checks. A `system_prompt` of your own replaces it. Every verdict
is logged as `ai: verdict indicator=… label=… thread=…`, so two asks about one
indicator can be compared.

### Answers as cards

An answer that opens with its verdict line is posted as a card (a Mattermost
message attachment) that holds all of it; the post has no message of its own.
`AI.cards: False` posts plain text, as before.

| Part of the answer | Where it is |
| :- | :- |
| the verdict (`Verdict for 192.0.2.1: SUSPICIOUS`) | the card's heading |
| the reason on the verdict line | the first text of the card, under the heading |
| everything after them: the reasoning, **Go deeper**, the hunt offer, the `Queried` and `Incomplete` lines | the rest of the card |
| the worst verdict in the answer | the colour of the card's border: `MALICIOUS` red, `SUSPICIOUS` amber, `BENIGN` and `NO KNOWN BAD` green, `INCONCLUSIVE` Mattermost's default |

An answer with a list of evidence is laid out in the card, a heading for each
part, so it does not read as one block of text:

| Heading | What is under it |
| :- | :- |
| the name a bullet opens with (`AbuseIPDB`, `Shodan`) | that bullet |
| **Evidence**, or the line the model wrote above them (`What matters for us:`) | the bullets, when they do not all open with a name |
| **Summary** | prose before the evidence |
| **What to do next** | prose after the evidence |
| **Go deeper**, **Hunt query** | the follow-up lookups and the offer of a hunt query |
| **Sources queried** | the sources that answered as one list, and the ones that did not with what happened |
| **Incomplete** | the sources a verdict had to do without |

Nothing of the answer is left out or reworded; only the `Queried` line is
tidied, and a line above bullets that each open with a name is left out, as each
has a heading of its own. The layout is made by the bot from the text the model wrote, so the
prompt and the verdicts are the same with and without it. An answer without a
list keeps its text as the card's text. An answer about several indicators has
a verdict line for each; those do not fit one heading and are the first lines
of the card.

An answer with no verdict line that rests on lookups, such as one about a CVE,
an AS number or an ATT&CK technique, is a card too when it has a list of
evidence. It is laid out the same way, without a heading: its first paragraph
is the **Summary**. Its border has Mattermost's default colour, unless a
verdict line further down gives it one. Without lookups or without a list it
stays plain text, because **Evidence** would be the wrong name for a list in,
say, an answer on what the analyst can do.

- **Mattermost does not search attachments.** With the verdict in the card, an
  answer is no longer found by searching for its indicator or its label. The
  question that was asked is still found, and the answer is in its thread.
- A notification shows the card's fallback text: the verdict line without its
  markup, or the first paragraph of an answer without one.
- A hunt query is plain text, and so is a reply without a verdict line that
  has no lookups or no list, such as a refusal. So is an answer whose text
  after its first paragraph is longer than 8,000 characters, because a long
  text is split over several posts and a card is not.
- The thread is the analyst's memory. The answer as the model wrote it is kept
  with the post (`ai_card_head` and `ai_card_text` in its props) and read from
  there, so a follow-up question sees the same text as before. A card posted
  before this change, with the verdict as the post's message, is still read
  back.
- The raw evidence posts of `full` mode are not cards.

### What an answer cost

Under every answer, in small print, is what it took:

```
qwen3-27b · 3 model calls · 12,431 tokens in, 1,104 out · 18 s · $0.0042
```

- **The model and its calls.** The model is `AI.model`. A call is one request
  to the endpoint: a question, each round of lookups, and a request repeated
  when `tool_mode: "auto"` falls back to prompt mode.
- **Tokens.** What the endpoint reported in `usage` (`prompt_tokens` and
  `completion_tokens`), summed over the calls. Left out when a call did not
  report them.
- **Time.** From the question to the answer, lookups included.
- **Price.** What the endpoint reported for every call: LiteLLM's
  `x-litellm-response-cost` header, or a `cost` number in `usage`. An endpoint
  that reports none, such as OpenAI's own API, a local Ollama or llama.cpp,
  shows a price only with your own prices in dollars per million tokens:

  ```yaml
  AI:
    price_per_million: {input: 3.0, output: 15.0}
  ```

  A price is shown only when it is known for the whole answer.

It is the footer of the card, or of a small attachment under an answer in plain
text (with `AI.cards: False` too), and not part of the answer's text: the thread
is read back to the model, which has no use for it. `AI.cost_footer: False`
leaves it out. A hunt query (`@ai hunt kql`) has no such line.

## Getting the same answer twice

Asked about one indicator twice, the AI can give two different reads. Most of
that comes from the lookups, not the wording: left to itself the model picks a
handful of the modules on offer, and a different handful the next time.

**A lookup plan** fixes the sources a verdict rests on. The bot runs them itself,
in order, before the model is asked anything:

```yaml
AI:
  lookup_plan:
    ip: ["abuseipdb", "greynoise", "virustotal", "threatfox", "ipinfo"]
    domain: ["virustotal", "urlscan", "circlpdns"]
    sha256: ["virustotal", "malwarebazaar", "threatfox"]
```

- The plan runs for the indicators a message names, and for a pivot it approves.
  It does not run for indicators from earlier in the thread that the message
  does not name. For one it names again, it runs only the lookups no earlier
  reply got an answer from: a source that returned data, or "no data", is not
  asked again, and one that failed or was cut by the budget is. The model is
  told so. The same holds for the lookup rules.
- An indicator the message asks not to look up is left out of the plan: a
  phrase such as "do not", "don't", "skip", "no need to", "avoid", "ignore" or
  "leave out", then, up to the next comma, "but", "instead", "then" or the end
  of the sentence, the indicator itself or a noun for its type ("Do not resolve
  the hostnames" covers every domain in the message). It stays approved, and
  the model is told the plan skipped it and to look it up only if the message
  asks for that lookup: a phrase read wrongly ("don't trust VirusTotal on
  203.0.113.7, check it with abuseipdb") costs the plan's lookups, not the one
  the analyst asked for.
- The plan and the rules stop `lookup_plan_reserve` (2) lookups short of
  `max_tool_calls_per_turn`, so the model has those for what the analyst asked.
  A lookup this cuts is named in the `Incomplete` line like any other budget cut.
  The plan always keeps at least one; `0` lets it spend the whole turn.
- The model reads the results and may add lookups of its own, for detail, with
  what is left of `max_tool_calls_per_turn`.
- A planned lookup is checked like any other: a module that is blocked, or that
  the user may not use in the channel, is left out and the refusal is logged.
- A message that names several indicators shares one budget. The plan is dealt
  out one module at a time across them, in the order of each list, so when
  `max_tool_calls_per_turn` ends it early every indicator has had the modules
  its list starts with. Put the sources you trust most first, and raise the
  limit if your analysts often ask about several indicators at once.
- When a planned lookup fails, times out, is rate limited, is not configured,
  has its key refused by the service (`key refused`, where the module says
  "authentication failed") or is cut by the budget, the bot adds an
  `Incomplete: …` line under the answer,
  naming the indicator and the source. A read that rests on fewer sources than
  usual then says so, in the same words every time. A lookup the model asks for
  and the budget cuts is named there too, unless the same lookup already ran
  this turn.
- The progress line ("Checking … with …") names only the lookups that will
  run. One that a module, an ACL, the analyst's approval or the budget is about
  to refuse is not named, from the plan, a rule or the model alike.

**Lookup rules** add sources when the plan's results call for them. A rule
names a lookup to wait for, the words to look for in what it returned, and the
lookups to run when one of them is there:

```yaml
AI:
  lookup_plan:
    ip: ["abuseipdb", "virustotal", "ipinfo", "threatfox", "alienvault"]
  lookup_rules:
    ip:
      - when: abuseipdb
        contains: ["Portscan", "Brute-force"]
        run: ["greynoise"]
      - when: abuseipdb
        contains: ["Data Center", "Hosting", "VPN", "Open proxy"]
        run: ["proxycheck", "vpndetection"]
      - when: threatfox
        run: ["circlpdns"]
```

- The rules run after the whole plan, before the model is asked, in the order
  they are listed. Each reads what the plan and the rules above it returned, so
  a rule can wait for a lookup an earlier rule added.
- `contains` is matched in the text the AI reads, case ignored; any one of the
  words is enough. Without `contains`, the rule fires when the lookup returned
  data. A lookup that failed or found nothing fires no rule.
- A rule only looks up the indicator it read about. What a source returned can
  add a source, never a new indicator: that still takes the analyst's approval.
  Text in a result can be shaped by whoever controls the indicator (its
  hostname, for one), so a word in a rule can be planted; the most that buys is
  a lookup of that same indicator, inside the budget.
- A source the plan or a rule above already asked about the indicator is not
  asked again. The allow-lists, the ACLs and both budgets hold as for the plan,
  and a lookup the budget cuts is named in the `Incomplete: …` line.
- A rule whose `when` is in neither the plan nor an earlier rule's `run` for
  that type could never fire, and stops the bot at startup, as a malformed rule
  does.
- Rules spend the same `max_tool_calls_per_turn` as the plan, and what they
  leave is what the model gets. Plan plus the rules that fire most often should
  stay under that limit.

Results are reused for `Modules.cache_seconds` (15 minutes by default, see
[OPERATIONS.md](OPERATIONS.md)), so a second ask inside that window gets the same
evidence. Failures and "no data" notices are not kept.

Two settings narrow what is left:

- `temperature: 0` is the default. An endpoint that takes a seed can be pinned
  further with `extra_body: {seed: 1}`.
- `tool_mode: "auto"` can switch to prompt mode after the first request and stay
  there until restart. Set `"native"` or `"prompt"` once you know which your
  endpoint needs, so every request is built the same way.

## Evidence modes

- `compact` (default): an analyst-voice narrative plus a one-line
  `Queried: threatfox(8.8.8.8) → ok` sources footer.
- `full`: the narrative, then the raw module tables as follow-up posts — the same
  output an `@`-command gives you, capped at `max_evidence_chars` per tool.

Switch per-thread with `@ai full …` or `@ai brief …`; the choice sticks for that case.
Raw evidence is tagged and is *not* replayed into the model's context on later turns,
so turning it on does not inflate token cost as the case grows.

## What the analyst can do next

An answer can end with two things for the analyst to pick up. Neither runs
anything by itself.

### Follow-up lookups

The AI may suggest up to two lookups it did not run, each with the reason the
evidence gives for it:

```
**Go deeper** (lookups you can run yourself):
- `@crtsh evil.example.com`: the certificate history may show sibling hosts
- `@ransomlook lockbit`: ThreatFox names this family
```

A suggestion is either one of the AI's own lookup modules that it did not reach
this turn, or a module from `followup_modules`: modules the AI cannot call, which
you allow it to name.

```yaml
AI:
  followups: True                               # False: the AI is not asked for them
  followup_modules: ["ransomlook", "dnstwister"]
  followup_verdicts: ["MALICIOUS", "SUSPICIOUS", "INCONCLUSIVE"]
  max_followups: 2
  source_kinds: {}                              # for example {intel: ["mymodule"]}
```

The model only names a module and a query. The bot checks both and writes the
command itself, and drops a suggestion when:

- the module is unknown, not listed, or one this user may not run in this channel;
- the query is an indicator the analyst has not approved, or of a type the module
  does not take;
- the same lookup already ran this turn.

A module from `followup_modules` that declares no indicator types may also be
given a plain name from the evidence (a malware family, a threat actor): letters,
digits, spaces, dots, dashes and underscores, 60 characters at most. That name is
the model's reading of tool output, so list only modules where running a wrong
name costs nothing. Leave active probes and modules about people off the list
unless you want the AI to point analysts at them.

A model left to itself suggests a lookup under nearly every answer, usually
"for more context". So a suggestion that is valid is still only shown when the
bot's own checks pass. None of them asks the model anything:

| Check | A suggestion is dropped when |
|---|---|
| Verdict | the indicator's verdict in this reply is not in `followup_verdicts`. By default `BENIGN` and `NO KNOWN BAD` get none, and neither does an answer without a verdict line (a CVE, an AS number, an ATT&CK technique, plain conversation). |
| Kind | the verdict is `MALICIOUS` and a source of the same kind already answered for that indicator. "Ask one more feed whether this is tied to a campaign" changes nothing once the verdict is `MALICIOUS`; passive DNS after a feed, or a URL feed after a sample repository, is a pivot. Under `SUSPICIOUS` or `INCONCLUSIVE` one more source of the same kind can still move the verdict, so it is kept. The kinds are in `SOURCE_KINDS` in `ai_analyst.py` (intel, reputation, samples, distribution, web, pdns, certificates, scanning, exposure, network, registration, anonymizer, vulnerability); `source_kinds` adds or moves modules. A module with no kind always counts as new. |
| Evidence | its reason names nothing that this turn's lookups returned for that indicator. What counts is a word that looks like a name or a value (a capital inside the sentence, a digit, or a dot inside the word) and that is in the lookup results: a malware family, a domain, a port, a tag. A source's own name, the indicator itself and general terms such as DNS or C2 do not count. A turn that ran no lookups has no evidence, so it shows none. |
| Name | the query is a name and that name is not in this turn's lookup results. |
| Thread | the same lookup already returned in this thread (read from the source footers), or the same suggestion was already shown in it. A lookup that failed earlier may be suggested again. |
| Limit | the answer already shows `max_followups`. |

The evidence check is a word match, not understanding: a reason can name a
term from the evidence and still be a weak one, and a good reason phrased
without such a term is dropped. It errs towards showing nothing.

Which lookups are suggested can differ between two asks about the same
indicator; the verdict rules do not depend on them. Every dropped suggestion is
in the log with its reason (`ai: follow-up dropped (reason) …`), so the checks
can be tuned from what they refused.

### Hunt queries

Under a `MALICIOUS` or `SUSPICIOUS` verdict the bot adds one line that offers a
search for the analyst's own environment. The analyst asks for it with the query
language:

```
@ai hunt kql
@ai hunt spl 203.0.113.7
```

Without an indicator, the hunt covers every indicator whose latest verdict in
the thread is `MALICIOUS` or `SUSPICIOUS`. It runs no lookups and spends no
lookup budget.

```yaml
AI:
  hunt_offer: True          # False: no offer line; the keyword still works
  hunt_templates:
    kql:
      ip: 'DeviceNetworkEvents | where RemoteIP == "{indicator}"'
      domain: 'DeviceNetworkEvents | where RemoteUrl has "{indicator}"'
  hunt_languages: []        # more names to recognise as a query language
```

- **With a template** for that language and indicator type, the bot fills in
  `{indicator}` and posts the query. The model is not asked, so the query is the
  same every time and uses your own table and field names.
- **Without one**, the model writes an example and the bot marks it as such. The
  model cannot see your schema: a query with a wrong field name returns nothing,
  and nothing is easy to read as "not seen here". Write templates for the
  languages your analysts use.

An indicator with a quote, a backtick, a backslash, a pipe or a semicolon in it
is left out of both, with a line that says so: it could end a string in the
query and start something else.

`hunt` only counts as the keyword when a known query language follows it and
nothing but indicators after that. "hunt for more on this" is an ordinary
question.

## Lookups through the MCP server

By default the AI runs the modules inside the bot. With `tools: "mcp"` in the `AI:`
block it asks an [MCP server](../README.md#mcp-server-optional) to run them, with a key of its
own. The API keys can then live with that server, and the AI spends that key's
budget. Nothing else changes: who may ask, which indicators may be looked up and the
call limits above are still decided in the bot.

**→ [The AI analyst as a client](MCP.md#the-ai-analyst-as-a-client)**
