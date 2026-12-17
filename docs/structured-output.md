# Structured command output

A command module may return data instead of a finished Markdown message. The
framework renders it. Tracking issue: #348; the idea is TTycho's (#27).

Both shapes are accepted, and nothing asks a module to change:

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
without the setting gets cards. Only the channel changes: the AI analyst, the MCP server and the lookup cache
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
  binds; with a command, one post with a section for every module it reaches.
  `!map`: every module here with its binds and what it does, and for a bot
  admin the modules not bound here. `!map status` (`matterbot_admin.status_result()`):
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

## Porting a module

Ported so far:

| Module | What it shows |
| :- | :- |
| `netapi` | one record as a field/value table; a verdict and a validated link as `x-mb:markdown` |
| `urlscan` | several records as a table; one section per hostname; links kept only when they are on the configured API host with the expected path |
| `d3fend` | one record for the technique, its links built from the validated ID; the countermeasures as a table, by tactic in D3FEND's order, a row per countermeasure with its artifacts merged; a link only for an ID and a name of the D3FEND ontology |
| `malapi` | one record read from the API's page (no JSON); a label of the page is a field's name only when it is words, else it is data under Other; the addresses of the documentation and the sample stay data, not links |
| `alienvault` | several endpoints merged into one record, in a fixed order, without repeated rows; a count of the endpoints that did not answer |
| `virustotal` | one record per indicator type, its fields in groups (DNS, Certificate, Verdict); a second section from a second request (ATT&CK) that may fail without costing the first; links built from a validated id, never taken from the answer; an upload |
| `unprotectit` | the techniques that match as a table, at most `MAX_TECHNIQUES`, a page linked only for a key that is a slug; the matching detection rules and code snippets as uploads, which pass 10 and go on posts of their own; a cache rebuild said in the reply's note |
| `mwdb` | a module moved from a vendor library to `requests` so the harness can drive it; the kind of record chosen by the `type` in the answer; an id from the answer checked before it goes into the next request's path |
| `ip2locationio` | one record in three groups (Location, Network, Detection); a country flag outside the code span, shown only when the code and the name pass a check, as `x-mb:markdown` |
| `asnwhois` | one record from CAIDA ASRank (name, country with its flag, registry, rank, peers, providers, customers, customer cone, coordinates) and the address OpenStreetMap has for its coordinates, with OpenStreetMap's attribution |
| `geolookup` | one record: the address, the country with its flag, and a link to the place on the map, with OpenStreetMap's attribution |
| `macvendors` | one record with the vendor; the address shown as `00:11:22:33:44:55`, however it was typed |
| `yaraify` | the file in groups (File, Seen, Detection) and the matched rules as a second section, one line per rule in the card; values collected over all scans and shown once |
| `fourplebs` | several posts as a table, newest first: date, an excerpt around the search term, a link built only from a configured board and ASCII post numbers; names, tripcodes and media never shown |
| `icij` | several matches as a table, the API's order: name, type, source, score, a link only for a node id of digits; the note that a listing is not evidence of wrongdoing |
| `openmeasures` | a request per site, all at once, its posts as a list (site, date in UTC when the site gives a time zone, text on one line, address typed `url` so it is defanged); a site that fails, or has not answered within `DEADLINE` seconds, is a note, and costs only its own posts |
| `ipwhois` | one record in two groups (Location, Network); the ISP left out when it is the organisation again |
| `ripewhois` | registry keys read in any case, so ARIN's `Country` and RIPE's `country` both count; each value once over all records |
| `threatfox` | the IOCs ThreatFox lists as a table (IOC, malware, threat, confidence, first seen, tags, a link to the IOC's page), newest first and at most `MAX_RESULTS`, `tone` danger; an address is matched as a whole, a domain or URL exactly |
| `bssc` | one record with only the fields the answer has, Targeted Countries with flags through `cmdutils.country_field()`, `tone` danger for a `BAD` reputation; the associated references as a table, each linked only for a plain web address |
| `vpndetection` | Detection flags, the Tor or relay details, Network and Location; `tone` warning for a VPN, Tor exit or relay |
| `crtsh` | several records as a table, one line each in the card: the newest certificate per common name |
| `peeringdb` | the network record from one request (`depth=2`), then a table with a row per internet exchange, the most capacity first, and a table of facilities; a note on the rows left out |
| `phishstats` | the reports as a table, newest first, `tone` warning; each URL and address typed `url` or `ipv4-addr`/`ipv6-addr`, so the renderer defangs them |
| `botscout` | one record: the verdict, and how often BotScout saw the value as each kind in a group; `tone` danger for a listed one |
| `sslmate` | several records as a table, one line each in the card; a note on the older certificates not shown |
| `onionlookup` | one record in two groups (Seen, Content); its recorded answers in `tests/fixtures/onionlookup/`, see below |
| `reversinglabs` | an A1000 sample as a card row, the A1000 answer attached as JSON and the sample as the A1000 sends it (downloaded last, within `SAMPLE_SECONDS`), and TitaniumCloud's malware presence as a card; an address, domain or URL as a card with its top threats and DNS records as tables |
| `cyberthreat` | a record per hit on an address, one per domain with its subdomains, one for an actor; `tone` warning for a hit; recorded answers without indicators, see below |
| `honeydb` | one record for the threat info, `tone` warning when the honeypots saw the address; the per-day history as a table with a link under it |
| `euvd` | a record for an EUVD or CVE ID, `tone` danger for an exploited or critical one and warning for a high one, its references as a list; a search as a table of the 10 most recently updated, at most `MAX_PAGES` pages read, all of them in an attached CSV |
| `iplocation` | one record: the country with its flag, the ISP and the IP version; a value that is no address left to geolookup under the binds they share |
| `tweetfeed` | the IOCs that match as a table, newest first, at most `LIMIT`; only those that match in the attached JSON |
| `metadefender` | one record for the file, address or domain, `tone` danger for an infected file and warning for any detection; the engines or sources that detected it as a second section, as a table |
| `threatrip` | one record from whichever of its known field names the answer uses; no `tone`, as ThreatRip's severity words are not documented |
| `wayback` | one record, its newest and oldest snapshots in groups; a link only for a plain web address |
| `chainabuse` | the address's reports summed up in a card (count, categories, chains), the newest reports as a table |
| `maltiverse` | the record as a card, `tone` from its classification; its blacklist entries as a table |
| `pulsedive` | the indicator as a card (its dates, risk and risk factors), `tone` from its risk; threats and feeds as tables |
| `abuseipdb` | one record for an address (its Network in a group) or a range; `tone` warning from a 25% abuse confidence and danger from 75%, AbuseIPDB's own thresholds for its blacklist |
| `ipinfo` | one record in two groups (Location, Network); the token in an `Authorization` header, and none when it is not set |
| `circlpdns` | several records as a table, newest first, one line each in the card; a note on the records left out |
| `malwarebazaar` | each sample of the hash as a card row, its MalwareBazaar page a link (`x-mb:markdown`) |
| `urlhaus` | a URL as a card; a payload hash as a table of the URLs that served it (at most `MAX_URLS`), each URLhaus page a link |
| `malshare` | the sample's record as a card, its sources defanged in a list |
| `bootloaders` | one section per matching entry (at most `MAX_ENTRIES`), its Samples and Links in groups; detection rules and resources as links, not downloads |
| `variot` | a vulnerability or an exploit as one record (an exploit's code attached), `tone` from the CVSS v3 rating; a search as a table, a CVE looked up as a CVE |
| `dnstwister` | a table of the lookalikes that resolve or have a mail server: lookalike typed `domain-name` and address typed by its version, so both are defanged; the counts (checked, with neither, failed, over the request limit) as notes |
| `kaspersky` | the zone with its documented meaning (`tone` from it) and the general information as a card, addresses and names typed so they are defanged, the categories read from the general information; a file's detections as a table, the description a link only to a page on threats.kaspersky.com |
| `proxycheck` | one record in three groups (Network, Location, Detections): the risk score as a number with its `tone`, the kinds of service it is flagged and not flagged as, the attacks seen; the country by `cmdutils.country_field()` |
| `validin` | a table per record type in the documented order, NX last, the latest first (at most `MAX_RECORDS_PER_TYPE`), times as dates, addresses and names typed by their shape; the name only when it is not the value asked about |
| `shodan` | a host as a field/value record (names and domains each a typed field, ports, tags, the CVE IDs of its banners) and its services as a table (TLS from `ssl.versions`, a banner's `vulns` counted), `tone` danger for a `c2`, `compromised` or `malware` tag and warning for a host with vulnerabilities; a host-name search, `count` and `search` as tables with their facets, `search` reading at most `MAX_PAGES` pages; Shodan's JSON as uploads |
| `censys` | a host as a field/value record (the AS, the country by `cmdutils.country_field()`, DNS names each a typed field, the services' vulnerabilities by severity) and its services as a table with the TLS version named (the key exchange group when Censys gives no version), `tone` danger for a threat and warning for a critical or high vulnerability; a certificate as a record and the addresses offering it as a table; Censys's JSON as uploads |
| `greynoise` | the community answer as one record (classification, name, last seen, a link only to the GreyNoise Visualizer), `tone` from the classification; `ipcontext`, `ipquick` and `riot` as one record in the groups Internet Scanner, Network and Business Service, with the tags as a table and what the address scanned |
| `hybridanalysis` | a hash as a field/value record (hashes typed, verdict, threat score, AV detection, family, names), `tone` from the worst verdict; its reports, and the ATT&CK techniques, signatures and extracted files of the first report that succeeded, as tables; its network as typed fields; samples similar to it or in its context as a table; every answer as one upload; a search as a table of samples |
| `triage` | a search as a table of samples, read a page at a time up to `limit`, the samples read as an upload; a sample's overview report as a field/value record (score, family, tags, ATT&CK, hashes typed), `tone` danger from score 8 and warning from 6, its malware configuration with each C2 a typed field, its network indicators typed and its signatures as a table; the report and the sample file as uploads |
| `opencve` | a CVE as a field/value record (each CVSS version with its rating and vector, EPSS and percentile from FIRST, the CISA KEV listing, SSVC, weaknesses, products), its ID a link built only from a CVE ID, `tone` danger for a KEV listing or a score from 9 and warning from 7; OpenCVE's record as an upload; a search as a table of the 10 updated most recently, each looked up for its scores and FIRST asked once for all of them, pages asked by number on the configured address, at most `MAX_RESULTS` CVEs read into an attached CSV |
| `netlas` | a host as a field/value record (an address's PTR names, network, AS and anonymity labels; a domain's addresses, name servers, registrar and dates; names and addresses typed), its ports and the indicators of compromise Netlas holds as tables, `tone` danger for any indicator; `whois` as a field/value record, for an address the narrowest network it is in; Netlas's JSON as uploads |
| `zoomeye` | a search as a table of services (address, port, service, product, domain, country, banner, last seen), the query as sent; the page read as an upload |
| `fofa` | a search as a table with a column per field of `FOFA_FIELDS` (an address, a domain and a URL typed), the query as sent; the page read as an upload |
| `leakix` | a host or a domain as a field/value record (addresses, reverse names, network, AS, country and tags from its events), its services and its leaks as tables, the leaks the most severe first, at most `MAX_ROWS` services and `LEAKLIMIT` leaks, `tone` danger for a critical or high leak and warning for a medium one; a domain's subdomains as a table; credentials LeakIX found are never shown; LeakIX's JSON as uploads |
| `dnsdumpster` | a table per record type (A, CNAME, MX, NS) with a row per address (host, address, PTR, AS, range, country; names and addresses typed), at most `MAX_ROWS` rows each; DNSDumpster's JSON as an upload |
| `haveibeenpwned` | `breach` as a field/value record (dates, accounts, data classes, flags, the description as text, a logo only from HIBP's own logo host), `tone` warning for malware or stealer logs; `email` as a table of its breaches, newest first, and `domain` as a table of its breached addresses, at most `MAX_ROWS` rows, `tone` warning; a 404 as no breach, not a failure; HIBP's JSON as an upload |
| `apivoid` | APIVoid's v2 API (a POST with the key in an `X-API-Key` header; a v1 address in `settings.py` is replaced): `iprep`, `domainrep` and `urlrep` as a field/value record (risk score, detections, location, AS, and the anonymity, category and security flags that are true), `tone` warning when an engine lists the target; the engines that list it as a table, at most `MAX_DETECTIONS`; `dnslookup` as a table of records (`DNS_TYPES`), at most `MAX_RECORDS`; the credits left from `X-Service-Quota`; APIVoid's JSON as an upload |
| `httpx` | the first record ProjectDiscovery's httpx prints as a field/value record (URLs, status after redirects, title, server, technologies, the address it connected to, CDN, and the certificate's names, issuer, validity and problems); the record as an upload |
| `qualys` | `ip` and `host` as a field/value record per asset (names, addresses, hardware, OS, services, tags, TruRisk score, criticality), at most `MAX_ASSETS`, the assets as a JSON upload; `software` as a table of product versions and how many installs each has, at most `MAX_ROWS`, read over at most `MAX_PAGES` pages, every install as a CSV upload |
| `malpedia` | a section per actor, its MITRE ATT&CK TTPs from AttackMatrix in a group; malware families as a table; a sample attached as a zip |
| `docspell` | search results as a table, newest first, the highlights as `x-mb:markdown` with the document's text in code spans; each result's document attached; uploads as a table |
| `grayhat` | the newest file of each bucket as a table, newest first (at most `MAX_BUCKETS`); every file attached as CSV |
| `misp` | each event as a section of its own, so a card shows it as an attachment of fields: the event's ID as a link to it on the instance (`x-mb:markdown`), the TLP and other tags apart, and galaxy tags in a group under the galaxy's name, ATT&CK techniques as `T<id> <name>` |

A flag next to a country is the module's Markdown, so `cmdutils.country_field()`
builds it: with the flag only when the code is two letters and the name cannot
leave its code span, and as a plain data field otherwise.

1. Return the structured shape on success. Error and usage replies can stay
   legacy `messages`.
   A failure that belongs to one section of several (one hostname, one
   endpoint) can be that section's `preamble`. To post nothing, return
   `{'messages': []}` as before.
2. Put every API value in a field `value`. Remove the module's own `_cell()`
   escaping and its defanging.
3. Adapt the module's tests to read the rendered text:
   `to_legacy(result)['messages'][0]['text']`.
4. Ship `tests/fixtures/commands/<module>.json` with a real recorded answer; the
   safety harness then checks the rendered message.
   A module that answers only part of a type keeps its recorded answers in
   `tests/fixtures/<module>/` instead, listed in `MODULE_FIXTURES` in
   `tests/test_command_render.py`, which checks them for text that leaves its
   place. `onionlookup` is one: it declares domains and URLs so that `@ioc`
   sends it onion addresses, and the harness's R4 would ask it about
   `example.com`.
   The harness answers every request of a lookup with that one answer, so
   for a module that asks several endpoints it covers one endpoint's shape. The
   others are safe for the same reason, as long as every API value is a field
   `value`; cover their parsing in the module's own tests.
   No indicator from a source that lists bad infrastructure goes into this
   repository: in its recorded answer, replace the addresses, domains, host
   names and URLs it lists with `<REDACTED>`, and use a value reserved for
   documentation as the query (`192.0.2.1`, `example.com`), as `cyberthreat`
   does.
   A package a module imports that loads `requests` itself when it is imported
   (`tldextract`) is in `PRELOADED` in `tests/test_command_output_safety.py`,
   so the harness loads it before it fakes `requests`. CI installs it
   (`.github/workflows/tests.yml`); to run the tests locally, install it too
   (`pip install tldextract`).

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
  to record one, and it imports `tldextract`, which the CI run does not install.
