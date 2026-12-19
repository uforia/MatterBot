# MatterBot — `matterfeed` Sources

[← Back to README](../README.md)

`matterfeed` aggregates news/advisory sources on a schedule and posts updates to a
channel. Every source is a module under `modules/`, categorized in one or more
topic(s); users can subscribe/unsubscribe per source or per topic.

The currently supported sources are listed below:

| Name                                                                                             | Type           | API Key Required | Paid Subscription |
| ------------------------------------------------------------------------------------------------ |:--------------:|:----------------:|:-----------------:|
| 0dayfans Security News                                                                           | RSS            | No               | No                |
| 1275 Новости (RU)                                                                                | RSS            | No               | No                |
| ABB Advisories                                                                                   | RSS            | No               | No                |
| Akamai Security Blog                                                                             | RSS            | No               | No                |
| Any.run Cybersecurity Blog                                                                       | RSS            | No               | No                |
| Aqua Security Blog                                                                               | RSS            | No               | No                |
| Arctic Wolf Security Blog                                                                        | RSS            | No               | No                |
| Asec Ahnlab Threat Intelligence                                                                  | RSS            | No               | No                |
| Attackiq Threat Intelligence                                                                     | RSS            | No               | No                |
| Australian Cyber Security Centre                                                                 | RSS            | No               | No                |
| AWS Security Bulletins                                                                           | RSS            | No               | No                |
| Bad Sector Labs Newsletter                                                                       | RSS            | No               | No                |
| Barracuda Threat Intelligence                                                                    | RSS            | No               | No                |
| Bishop Fox Offensive Security                                                                    | RSS            | No               | No                |
| Bitdefender Labs                                                                                 | RSS            | No               | No                |
| Bleepingcomputer News                                                                            | RSS            | No               | No                |
| Bluesky Social Network                                                                           | RSS            | No               | No                |
| Bosch PSIRT Advisories                                                                           | RSS            | No               | No                |
| Breakglass Intelligence Blog                                                                     | RSS            | No               | No                |
| Broadcom Symantec                                                                                | RSS            | No               | No                |
| Bruce Schneier's Blog                                                                            | RSS            | No               | No                |
| BushidoToken Threat Intel                                                                        | RSS            | No               | No                |
| Canadian Centre for Cyber Security                                                               | RSS            | No               | No                |
| CERT Bundesrepublik Deutschland                                                                  | RSS            | No               | No                |
| CERT Česká Republika                                                                             | RSS            | No               | No                |
| CERT Eesti Vabariik                                                                              | RSS            | No               | No                |
| CERT European Union                                                                              | RSS            | No               | No                |
| CERT Groussherzogtum Lëtzebuerg                                                                  | RSS            | No               | No                |
| CERT Instituto Nacional de Ciberseguridad                                                        | RSS            | No               | No                |
| CERT Latvijas Republika                                                                          | RSS            | No               | No                |
| CERT Republica Moldova                                                                           | RSS            | No               | No                |
| CERT Repubblica Italiana                                                                         | RSS            | No               | No                |
| CERT Republik Österreich                                                                         | RSS            | No               | No                |
| CERT Republika e Shqipërisë (AL)                                                                 | RSS            | No               | No                |
| CERT Republika Slovenija                                                                         | RSS            | No               | No                |
| CERT République Française                                                                        | RSS            | No               | No                |
| CERT Rzeczpospolita Polska                                                                       | RSS            | No               | No                |
| CERT Slovenská republika                                                                         | RSS            | No               | No                |
| CERT Türkiye Cumhuriyeti (USOM)                                                                  | JSON           | No               | No                |
| CERT VDE Industrial Advisories                                                                   | RSS            | No               | No                |
| CERT Репу̀блика Бълга̀рия (BG)                                                                     | RSS            | No               | No                |
| CERT Україна (UA)                                                                                | RSS            | No               | No                |
| CERT 中華人民共和國香港特別行政區 (HK)                                                              | RSS            | No               | No                |
| CERT/CC Vulnerability Notes                                                                      | RSS            | No               | No                |
| Checkmarx Application Security Blog                                                              | RSS            | No               | No                |
| Checkpoint (Email) Security Research                                                             | RSS            | No               | No                |
| Cisco Security Advisories                                                                        | RSS            | No               | No                |
| CiscoTalos Threat Intelligence                                                                   | RSS            | No               | No                |
| CISecurity                                                                                       | RSS            | No               | No                |
| Citizen Lab Research                                                                             | RSS            | No               | No                |
| Claroty Vulnerability Disclosures                                                                | RSS            | No               | No                |
| Cloudseclist Newsletter                                                                          | RSS            | No               | No                |
| CSHub (configurable list of CSHub feeds)                                                         | RSS            | No               | No                |
| CTO at NCSC Weekly Summary                                                                       | RSS            | No               | No                |
| Cybereason Threat Intelligence                                                                   | RSS            | No               | No                |
| CyberScoop News                                                                                  | RSS            | No               | No                |
| Cybersecurity Dive News                                                                          | RSS            | No               | No                |
| Cyble Threat Intelligence                                                                        | RSS            | No               | No                |
| DarkNet Blog                                                                                     | RSS            | No               | No                |
| Darkowl Darkweb Intelligence                                                                     | RSS            | No               | No                |
| Darkrelay Offensive Security Blog                                                                | RSS            | No               | No                |
| DataBreaches.Net News                                                                            | RSS            | No               | No                |
| DataBreachToday News                                                                             | RSS            | No               | No                |
| Datadog Security Labs                                                                            | RSS            | No               | No                |
| Datalekt.nl Nieuwsfeed                                                                           | RSS            | No               | No                |
| Deepinstinct Threat Intelligence                                                                 | RSS            | No               | No                |
| DeiC Sikkerhed/DKCERT                                                                            | RSS            | No               | No                |
| Deutsche Telekom CERT                                                                            | RSS            | No               | No                |
| DIVD CSIRT                                                                                       | RSS            | No               | No                |
| Doyensec Blog                                                                                    | RSS            | No               | No                |
| Dragos OT Security                                                                               | RSS            | No               | No                |
| Eclecticiq Intelligence Research                                                                 | RSS            | No               | No                |
| Eclypsium Threat Research                                                                        | RSS            | No               | No                |
| Elastic Security Labs                                                                            | RSS            | No               | No                |
| European Union Vulnerability Database                                                            | JSON           | No               | No                |
| Eye Security Research                                                                            | RSS            | No               | No                |
| F5 Labs Threat Intelligence                                                                      | RSS            | No               | No                |
| FalconForce                                                                                      | RSS            | No               | No                |
| FieldEffect Threat Intelligence                                                                  | RSS            | No               | No                |
| Forescout Cyber Alerts                                                                           | RSS            | No               | No                |
| Fortinet PSIRT/Threat Research Blogs                                                             | RSS            | No               | No                |
| GBHackers News                                                                                   | RSS            | No               | No                |
| Gendigital Threat Research                                                                       | RSS            | No               | No                |
| GitLab Patch Releases                                                                            | RSS            | No               | No                |
| Google Cloud Threat Intelligence                                                                 | RSS            | No               | No                |
| Google Project Zero                                                                              | RSS            | No               | No                |
| Google Security Blog                                                                             | RSS            | No               | No                |
| GreyNoise Threat Intelligence                                                                    | RSS            | No               | No                |
| Group-IB Blog                                                                                    | RSS            | No               | No                |
| Hacktron AI Threat Research                                                                      | RSS            | No               | No                |
| Harfanglab Threat Intelligence                                                                   | RSS            | No               | No                |
| Have I Been Pwned Latest Breaches                                                                | RSS            | No               | No                |
| Helpnet Security                                                                                 | RSS            | No               | No                |
| Horizon3 Threat Research                                                                         | RSS            | No               | No                |
| Hudson Rock Infostealers                                                                         | RSS            | No               | No                |
| Huntress Threat Intelligence                                                                     | RSS            | No               | No                |
| IBM X-Force Threat Reports                                                                       | RSS            | No               | No                |
| ICHI Internet Cyber Health Index                                                                 | RSS            | No               | No                |
| Intel 471 Blog                                                                                   | RSS            | No               | No                |
| Internet Crime Complaint Center Industry Alerts                                                  | RSS            | No               | No                |
| Internet Crime Complaint Center Press Releases                                                   | RSS            | No               | No                |
| Imperva Security Blog                                                                            | RSS            | No               | No                |
| Ivanti Security Advisories                                                                       | RSS            | No               | No                |
| Jamf Apple Security Research                                                                     | RSS            | No               | No                |
| Japan Vulnerability Notes (JVN)                                                                  | RSS            | No               | No                |
| Jenkins Security Advisories                                                                      | RSS            | No               | No                |
| JPCERT/CC Blog                                                                                   | RSS            | No               | No                |
| JPCERT/CC Warnings & Emergency Bulletins                                                         | RSS            | No               | No                |
| Kaspersky SecureList News                                                                        | RSS            | No               | No                |
| Kevin Beaumont@Medium (DoublePulsar)                                                             | RSS            | No               | No                |
| Kela Cyber Threat Intelligence                                                                   | RSS            | No               | No                |
| Kitploit Tool Updates                                                                            | RSS            | No               | No                |
| KnowBe4 News                                                                                     | RSS            | No               | No                |
| KQLQuery Blog                                                                                    | RSS            | No               | No                |
| KrebsOnSecurity Blog                                                                             | RSS            | No               | No                |
| Kubernetes CVE Feed                                                                              | RSS            | No               | No                |
| Kyberturvallisuuskeskuksen Suomi (NCSC-FI)                                                       | RSS            | No               | No                |
| Lab52 Threat Intelligence                                                                        | RSS            | No               | No                |
| MajorLeagueHacking News                                                                          | RSS            | No               | No                |
| Malware-Traffic-Analysis                                                                         | RSS            | No               | No                |
| Mastodon Social Network                                                                          | RSS            | No               | No                |
| MatterBot Github                                                                                 | RSS            | No               | No                |
| Microsoft Vulnerability & Threat Reports                                                         | RSS            | No               | No                |
| Morphisec Threat Intelligence                                                                    | RSS            | No               | No                |
| Moxa Security Advisories                                                                         | RSS            | No               | No                |
| Nasjonal sikkerhetsmyndighet (NorCERT)                                                           | RSS            | No               | No                |
| Nationellt CSIRT Sverige                                                                         | RSS            | No               | No                |
| Natto Thoughts                                                                                   | RSS            | No               | No                |
| NCSC Ireland Alerts & Advisories                                                                 | RSS            | No               | No                |
| Netwitness Intelligence                                                                          | RSS            | No               | No                |
| Nextron Systems Blog                                                                             | RSS            | No               | No                |
| NCSC Nederland Nieuws                                                                            | RSS            | No               | No                |
| NCSC Nederland Advisories                                                                        | RSS            | No               | No                |
| NCSC United Kingdom Advisories                                                                   | RSS            | No               | No                |
| Nemzeti Koordinációs Központ (NCSC-HU)                                                           | RSS            | No               | No                |
| Netskope Threat Labs                                                                             | RSS            | No               | No                |
| Nozomi Networks Advisories                                                                       | RSS            | No               | No                |
| NVISO Blog                                                                                       | RSS            | No               | No                |
| OffSec Threat Research                                                                           | RSS            | No               | No                |
| Offseq Threat Feed                                                                               | RSS            | No               | No                |
| Okta Security                                                                                    | RSS            | No               | No                |
| Onapsis SAP Security                                                                             | RSS            | No               | No                |
| OpenCVE feed of CVEs                                                                             | RSS            | Yes              | No                |
| Opensource Malware Threat Intelligence                                                           | RSS            | Yes              | No                |
| Orange Cyberdefense SensePost                                                                    | RSS            | No               | No                |
| Outpost24 Threat Intelligence                                                                    | RSS            | No               | No                |
| OX Security Blog                                                                                 | RSS            | No               | No                |
| Palo Alto/Unit 42 Advisories                                                                     | RSS            | No               | No                |
| Patchstack Wordpress Security                                                                    | RSS            | No               | No                |
| Persistent Security News                                                                         | RSS            | No               | No                |
| PhishingCatcher (suspicious-domains log watcher, scores hits against your configured domains)    | Log file       | No               | No                |
| Portswigger Threat Research                                                                      | RSS            | No               | No                |
| Prodaft Threat Intelligence                                                                      | RSS            | No               | No                |
| Proofpoint Threat Insight                                                                        | RSS            | No               | No                |
| Pulsedive Threat Intelligence                                                                    | RSS            | No               | No                |
| QNAP Security Advisories                                                                         | RSS            | No               | No                |
| Qualys Threat Research                                                                           | RSS            | No               | No                |
| Quarkslab Blog                                                                                   | RSS            | No               | No                |
| Quesma LLM Blog                                                                                  | RSS            | No               | No                |
| R136a1 Malware Analysis                                                                          | RSS            | No               | No                |
| RansomLook (with support for detection of keywords/regex)                                        | JSON           | No               | No                |
| Ransomware Data Leak (self-hosted JSON source, e.g. ransomleak output)                           | JSON           | No               | No                |
| Ransomwatch                                                                                      | JSON           | No               | No                |
| Recorded Future Threat Research                                                                  | RSS            | No               | No                |
| Red Asgard Threat Intelligence                                                                   | RSS            | No               | No                |
| Redcanary Security Blog                                                                          | RSS            | No               | No                |
| Reddit (configurable list of subreddits)                                                         | RSS            | No               | No                |
| Red Hat Product Advisories                                                                       | RSS            | No               | No                |
| Reliaquest Security Blog                                                                         | RSS            | No               | No                |
| Risky Bulletin                                                                                   | RSS            | No               | No                |
| RST Cloud Intelligence                                                                           | RSS            | No               | No                |
| runZero Threat Intelligence                                                                      | RSS            | No               | No                |
| S3 Eurom Research                                                                                | RSS            | No               | No                |
| SANS Internet Storm Center                                                                       | RSS            | No               | No                |
| Safedep Threat Intelligence                                                                      | RSS            | No               | No                |
| Sansec eCommerce Security Research                                                               | RSS            | No               | No                |
| Searchlight Security Research                                                                    | RSS            | No               | No                |
| Security.nl Nieuws                                                                               | RSS            | No               | No                |
| SebDraven                                                                                        | RSS            | No               | No                |
| Securitylab Новости (RU)                                                                         | RSS            | No               | No                |
| SecurityAffairs News                                                                             | RSS            | No               | No                |
| Sekoia Threat Intelligence                                                                       | RSS            | No               | No                |
| SentinelLabs Threat Research                                                                     | RSS            | No               | No                |
| Sick Advisories                                                                                  | RSS            | No               | No                |
| Siemens Product Advisories                                                                       | JSON           | No               | No                |
| SilentPush Threat Intelligence                                                                   | RSS            | No               | No                |
| Silobreaker Intelligence Blog                                                                    | RSS            | No               | No                |
| Snyk.io Security Blog                                                                            | RSS            | No               | No                |
| Socket.dev Blog                                                                                  | RSS            | No               | No                |
| SOCPrime Threat Intelligence                                                                     | RSS            | No               | No                |
| Sonicwall Advisories                                                                             | RSS            | No               | No                |
| Sophos Threat Research                                                                           | RSS            | No               | No                |
| Specterops Security Blog                                                                         | RSS            | No               | No                |
| Spiceworks Tech News                                                                             | RSS            | No               | No                |
| Sploitus Exploits                                                                                | RSS            | No               | No                |
| Splunk Threat Research                                                                           | RSS            | No               | No                |
| Starlabs Threat Research                                                                         | RSS            | No               | No                |
| StepSecurity Security Blog                                                                       | RSS            | No               | No                |
| Sublime Security Blog                                                                            | RSS            | No               | No                |
| Synacktiv Threat Research                                                                        | RSS            | No               | No                |
| Synaptic Security Blog                                                                           | RSS            | No               | No                |
| Synology Security Advisories                                                                     | RSS            | No               | No                |
| Sysdig Threat Research                                                                           | RSS            | No               | No                |
| Tenable Research Advisories                                                                      | RSS            | No               | No                |
| Thalium Threat Research                                                                          | RSS            | No               | No                |
| TheHackerNews News                                                                               | RSS            | No               | No                |
| The Record Media                                                                                 | RSS            | No               | No                |
| The DFIR-Report Blog                                                                             | RSS            | No               | No                |
| Threatanatomy Security Research                                                                  | RSS            | No               | No                |
| Threatfabric Mobile                                                                              | RSS            | No               | No                |
| Threatmon Threat Intelligence                                                                    | RSS            | No               | No                |
| Threatpost News                                                                                  | RSS            | No               | No                |
| TrailOfBits Security Blog                                                                        | RSS            | No               | No                |
| TrendMicro Research                                                                              | RSS            | No               | No                |
| Tripwire State of Security                                                                       | RSS            | No               | No                |
| Trustedsec Offensive Security                                                                    | RSS            | No               | No                |
| Trustwave SpiderLabs                                                                             | RSS            | No               | No                |
| Tweakers.net Nieuws                                                                              | RSS            | No               | No                |
| US-CERT National Cyber Awareness System (Advisories, Alerts, Analysis Reports, Current Activity) | RSS            | No               | No                |
| VARIoT IoT Vulnerabilities                                                                       | JSON           | Yes              | No                |
| Varonis Threat Research                                                                          | RSS            | No               | No                |
| Veeam Advisories                                                                                 | RSS            | No               | No                |
| Velociraptor News/Updates                                                                        | RSS            | No               | No                |
| Volerion Threat Intelligence                                                                     | RSS            | No               | No                |
| Volexity Memory Forensics & Threat Intelligence Blog                                             | RSS            | No               | No                |
| VulnCheck Blog                                                                                   | RSS            | No               | No                |
| Wallarm API Security                                                                             | RSS            | No               | No                |
| WatchGuard PSIRT Advisories                                                                      | RSS            | No               | No                |
| watchTowr Offensive Security Blog                                                                | RSS            | No               | No                |
| ESET WeLiveSecurity News                                                                         | RSS            | No               | No                |
| WikiJS Page Updates                                                                              | WikiJS GraphQL | Yes              | No                |
| Windows IR Blog                                                                                  | RSS            | No               | No                |
| Wiz.io Cloud Research                                                                            | RSS            | No               | No                |
| Xintra (Inversecos) Research Blog                                                                | RSS            | No               | No                |
| Yarix Threat Intelligence                                                                        | RSS            | No               | No                |
| Zero Day Initiative Upcoming Advisories                                                          | RSS            | No               | No                |
| Zetier Threat Intelligence                                                                       | RSS            | No               | No                |

## Batches

A source that publishes several entries at once fills the channel with as many
posts. With `batch_posts` on, the new entries of one source for one channel go
out as one post: the source's name once, then a line for each entry.

```yaml
Modules:
  batch_posts: True    # default: False. A number: from that many new entries.
```

```
**Sploitus Exploits**: 3 new
- CVSS `9.4` - [CVE-2026-150724](https://sploitus.com/exploit?id=...)
- CVSS `9.8` - [Exploit for PHP Remote File Inclusion in Canto](https://sploitus.com/exploit?id=...) - `CVE-2023-3452`
- [Exploit for CVE-2026-99490](https://sploitus.com/exploit?id=...)
```

- **A batch has no descriptions.** A line is the entry's first line without the
  source's name: its title and link, and whatever the module puts next to them.
  One new entry is posted as it always was, with its description.
- A post that is not a title with a description under it (a table, a post of
  several paragraphs, one with a file) is not put in a batch and stays a post
  of its own.
- Each entry is recorded on its own, as before, so nothing is posted twice and
  the setting can be turned on and off at any time. A batch that Mattermost did
  not take is not recorded, and the next cycle sends it again.
- The relevance scorer still judges every entry by itself, before the batch is
  made.
- What changes for readers: a reaction or a thread is on the batch, not on one
  entry of it.

### Groups

A module can say which of its entries belong together: `feedutils.grouped(post,
group, line)`. Two or more new entries of one group in one cycle are then one
post, also with `batch_posts` off; a batch of the whole source, when there is
one, still comes first. Sploitus groups its exploits by CVE, and names the
GitHub repository of each, so that five proofs of concept for one CVE are one
post and can be told apart:

```
**Sploitus Exploits**: 3 new for `CVE-2026-142748` - CVSS `9.8`, EPSS `99.99%`, KEV `2026-12-09` (ransomware)
- [Nancy521926/IISHotFixer](https://sploitus.com/exploit?id=...)
- [lidrissiwalid/NemesIIS-CVE-2026-142748](https://sploitus.com/exploit?id=...)
- [nemo1991/CVE-2026-142748](https://sploitus.com/exploit?id=...)
```

What the entries of a group share (for Sploitus: the CVE's CVSS and EPSS scores,
and whether it is in CISA's Known Exploited Vulnerabilities catalog) is said
once, in the heading the module gives with `feedutils.grouped(..., heading=...)`.
A Sploitus post of its own starts with those scores, before its title: they are
what a reader triages on.

- Only new entries are grouped, after the post history, and each is recorded
  on its own: an exploit for that CVE in a later cycle is a post of its own,
  and the ones posted before are not posted again.
- One new entry of a group is posted as it always was, with its own text.
- Sploitus reads an exploit's repository from its page once, and keeps what it
  found in `modules/sploitus/sploitus.repos.json`. A page that cannot be read
  is reported (`Partial  : sploitus ...`) and not read again: its entry goes
  without a repository, so that its text, by which the post history knows it,
  does not change. `REPOS = False` in the module's settings stops the page
  reads; the grouping stays.
- KEV and EPSS are shown, not filtered on: the CVSS filter decides what is
  posted, as before. They too are looked up once, when an entry is first seen,
  and kept with it: a post shows what was known when it was posted, and an
  EPSS score that moves or a CVE that CISA adds later does not post it again.
  For the new entries of a cycle that is one question to FIRST's EPSS API,
  and CISA's catalog is kept in `modules/sploitus/sploitus.kev.json` and asked
  for at most once an hour, "only if changed". When CISA cannot be read the
  catalog from before is used; what cannot be looked up is reported
  (`Partial  : sploitus ...`) and left out of the post. `KEV = False` and
  `EPSS = False` switch them off.

## A feed module's settings

A feed module is called with the settings in its folder: `settings.py` if there
is one, otherwise `defaults.py`. `matterfeed` reads them at every start and
keeps a copy in `feedmap.json`, next to the channels a feed is posted to.

That copy used to be made once, the first time a module was seen. A changed
address in `defaults.py`, or a `settings.py` written later, then did nothing for
an install that already knew the module. Now a start that finds a difference
takes the file's values and says which settings changed:

```
Fixing   : Module 'wallarm' settings follow defaults.py again: URL ...
```

A value changed by hand in `feedmap.json` under `SETTINGS` is therefore
replaced at the next start; put it in the module's `settings.py`. The channels
and topics in `feedmap.json` are not touched by this.

### Link previews

Mattermost shows a preview of the first link in a post: the page's title, its
description and, if the page has one, its picture. A source whose pages carry a
large picture fills the screen with every post. Such a module turns the preview
off in its settings:

```python
LINK_PREVIEWS = False                  # default: True
```

Its posts are then sent with the `remove_link_preview` prop, the same one a
user sets with "Remove preview" on their own post. The link itself stays. Only
`False` turns previews off. `offseq` ships with it off: its pages carry a
1200×630 picture. A `settings.py` replaces `defaults.py` as a whole, so one
written for such a module has to say `LINK_PREVIEWS = False` again.

## Source icons

Every feed post comes from the same account, so the only way to tell the
sources apart is the name at the start of each line. With `feed_icons` on, a
post starts with its source's icon:

```yaml
Modules:
  feed_icons: True    # default: False. An emoji name: on, with that emoji as the fallback.
```

```
:feed_abb: ABB Advisories: [Advisory - ...](https://...)
```

The icon is a custom emoji, `feed_<module>`, made from the favicon of the
source's site:

- **Fetched once.** After a cycle, `matterfeed` fetches the icon of each source
  that has no emoji yet and uploads it to Mattermost, which keeps it from then
  on. No source is started on after 60 seconds (`ICON_SECONDS`); the rest wait
  for the next cycle. The site is the host of the module's `URL`, or of the
  first of its `URLS`, with a first `feeds.`, `feed.`, `rss.` or `api.` left off.
- **A source without one** gets `:newspaper:`, or the emoji `feed_icons` names.
  Mattermost reads PNG, JPEG, GIF and WebP for an emoji. Of a `.ico` file, only
  a PNG inside it is used, and an SVG is not used at all, so a site that offers
  only those gets the fallback emoji too. Its `modules/<name>/<name>.icon` file
  says why, and the site is asked again after 30 days.
- **Nothing is fetched** for a module that posts from leak sites (`LEAK_SITE`),
  for one with no site of its own (no `URL`, or `URLS` per account, as
  `mastodon` has), or for a feed on FeedBurner, whose icon would be
  FeedBurner's.
- **Your own icon.** Upload an emoji named `feed_<module>` yourself and it is
  used, and nothing is fetched. Or name any emoji, picker or custom, in the
  module's settings:

  ```python
  ICON = "butterfly"                  # default: the favicon, or the fallback
  ```

Mattermost has to allow it: custom emoji on (System Console, Emoji, on by
default) and the bot's account allowed to create them (System Console,
Permissions). When it is not, the log says so once a day, and every post starts
with the fallback emoji.

The icon is added when the post is sent. The post history and `@feedsearch`
keep the text without it, so turning `feed_icons` on or off posts nothing again.

Why not the post's avatar: Mattermost shows another avatar only on a post an
incoming webhook sent, and since v12 it removes the avatar from every post
made through its API, which is how `matterfeed` posts.

## A channel per topic

Every source has one or more topics, and nearly all of them post to one default
channel. `topic_channels` gives a topic a channel of its own:

```yaml
Modules:
  topic_channels:
    Exploits: "feed-exploits"
    Vulnerabilities: "feed-vulnerabilities"
    Advisories: ["feed-advisories", "soc"]
```

- A source with a topic named there posts to that topic's channel, and **no
  longer to its own default channel** (the `CHANNELS` of its settings).
- A source with several topics named there posts to each of their channels.
  Many sources have two or three topics, so a post can land in more than one.
- A source with no topic named there posts where it always did.
- A channel that was subscribed to a source or a topic with `@subscribe` still
  gets its posts.
- The bot has to be a member of every channel named. A post for a channel it is
  not in is logged as an error and not sent.
- With `topic_channels_create: True` the bot sees to that itself. At every
  start it joins the channels named that it is not in, and creates the ones
  that do not exist: public channels in its own team, named as written. Its
  account needs Mattermost's permission to create public channels. A channel it
  could neither join nor create is named in the log, and nothing else stops.
  It invites nobody: a channel it made has only the bot in it until people join.
- Topic names are matched without regard to case.

Turning it on does not post anything twice: an entry that was already posted in
the default channel is noted for the new channel without being sent there.
**Turning it off again does**: what was posted in a topic's channel was never
recorded for the default channel, so each source's current entries are posted
there once.

## Unchanged feeds

Most feeds change a few times a day and are asked every ten minutes. When a
feed's server sends an `ETag` or a `Last-Modified` header, `matterfeed` gives
that value back on the next request, and the server answers "304 Not Modified"
without sending the feed again. A module then has nothing new to post, which
is what it would have found out by reading the whole feed.

- Every feed is still read in full at least once every six hours.
- The values are kept per module, in `modules/<name>/<name>.fetches.json`.
  Delete the file and the next request is a plain one.
- A feed whose server sends neither header is downloaded in full every time.
- `conditional_requests: False` under `Modules:` in `config.yaml` switches it
  off.

New Matterfeed modules can be created: see [Adding a feed](#adding-a-feed).
Every module is categorized in one or more topic(s). Users can subscribe or unsubscribe to specific newsfeeds or to a whole topic.

## Adding a feed

A module that only posts the newest entries of an RSS or Atom feed needs no
code of its own. Its `feed.py` is the same few lines as that of
`modules/bleepingcomputer`, which hand the work to `feedutils.rss_query()`, and
its `defaults.py` says what to read:

```python
NAME = "Example Blog"
URL = "https://blog.example/feed/"     # or URLS = ("https://...", "https://...")
CHANNELS = ("newsfeed",)
TOPICS = ("CTI",)
ADMIN_ONLY = False
ENTRIES = 10                           # how many entries of the feed to look at
```

A post is `<NAME>: [<title>](<link>)`, followed by the start of the entry's
description as a quote. The title and the link are a feed's own text, so they
are made safe for a Markdown link: a bracket in a title is escaped, and an
entry whose link is not an http(s) address is left out.

With `URLS`, a feed that cannot be fetched is logged and the other feeds are
still posted. A module that needs more than this (a key, an API, a filter)
writes its own `query()`.
## Checking that the feeds still answer

Sites move and drop their feeds, and `matterfeed` cannot tell most of that
from a quiet feed: an address that answers with entries from four years ago is
a successful run. `feed_health.py` fetches every `URL` and `URLS` in the
modules' `defaults.py` once and lists what needs a look:

```
python3 feed_health.py
python3 feed_health.py --only certeu,sophos --all
```

| State | Meaning |
|---|---|
| `dark` | No answer, an error status, or an answer that is not a feed (a web page where the feed was). |
| `refused` | HTTP 401, 403 or 429. The site turned this client away; it may still answer the bot's own host. |
| `empty` | A feed with no entries. |
| `stale` | The newest entry is older than `--stale-days` (default 180). Some sources publish that rarely. |
| `moved` | A good feed, reached through a redirect to another host. It works until the redirect is removed. |

`--check` exits 1 when an address is dark, for a scheduled job. `--json FILE`
writes every row.

It makes about 240 requests to third parties, so it is not part of the test
run. It reads `defaults.py` as text: no module is run, and a `settings.py` of
your own is not looked at.

## Edited entries

`matterfeed` knows a post by its text. A feed entry whose title or description
changes after it was posted is therefore a new post, and is posted again. For
an advisory that is revised that is what you want; for a blog that fixes a
typo it is noise. The choice is yours, in `config.yaml`:

```yaml
Modules:
  edited_posts: "ignore"    # default: "repost"
```

With `ignore`, an entry that was posted to a channel is not posted there again
while its link stays the same. It applies to the modules that use
`feedutils.rss_query()`, and to `offseq`, which rewrites the descriptions of
entries it already published; the others say nothing about which entry a post
is, and keep being known by their text.

The links are recorded under either setting, so turning `ignore` on later
does not make everything in a feed count as new. Two entries of one feed that
share a link count as one under `ignore`.

## Relevance scorer

A channel that subscribes to a feed module gets everything the module emits.
If that is too much, you can give `matterfeed` a function of your own that
scores each new post, and a threshold. A post that scores below the threshold
is not posted. Without the configuration below nothing changes.

MatterBot ships no scorer, only the hook. What is relevant differs per
organisation: a keyword list, a "does this CVE affect our stack" lookup, a call
to a model you run. [`docs/examples/feed_scorer_keywords.py`](examples/feed_scorer_keywords.py)
is a working keyword example to start from.

**The function.** A Python file that defines:

```python
def score(module_name, channel, content):
    return 0.2, 'routine advisory'      # a number, and a short reason for the log
```

It is called once for each new post and each channel the post goes to, just
before posting. The scale is yours; only the comparison with the threshold
matters.

**The configuration**, in `config.yaml`:

```yaml
Modules:
  scorer:
    file: "/etc/matterbot/scorer.py"
    threshold: 0.5    # a post scoring below this is not posted
    timeout: 5        # optional: seconds one call may take
```

The file is read again when it changes; no restart is needed.

**What the hook guarantees**

- **A scorer can only withhold.** It gets the module name, the channel and the
  text, and returns a number and a reason. It cannot add a post, add a channel
  or change a post's text.
- **A scorer that fails never holds a post back.** If it raises, takes longer
  than `timeout`, or returns anything but `(number, reason)`, the post is
  posted and the log has a `Scorer   :` warning that says why. After a timeout
  the scorer is not asked again by that worker process until the next cycle,
  so a scorer that hangs cannot use up the run time of every module. A
  configuration that cannot be used is an error in the log, and everything is
  posted.
- **Every withheld post is in the log**, with its score and the reason:

  ```
  Dropped  : fortinet => newsfeed => Fortinet PSIRT: [FG-IR-26-123 ... score 0.125 is below 0.5: routine advisory
  ```

- **A withheld post is judged once.** It is recorded like a posted one, so
  raising a score later does not bring it back.
- **The first run of a module is not scored**: it posts nothing anyway.

**If you put a model behind it.** Feed text is written by third parties, and
some of it by people who want it read. Text can be written to argue for its own
classification, and constraining a model's answer to a number does not limit
what the text can do to that number. Since the hook can only withhold, the
worst a manipulated scorer does is drop a post, which the log shows. Keep
deterministic rules (an allow list for the sources and words you never want to
miss) in front of a model, and do not send feed text to a hosted service you
would not send the feed itself to.

Not in the hook: holding a post back for a digest instead of dropping it, and
recognising the same advisory from two sources.

## Searching the feeds

matterfeed can keep the posts it sends that mention a CVE identifier or an ATT&CK
technique, so that they can be found again later:

```
@feedsearch CVE-2021-44228
@feedsearch T1059
```

The answer lists the posts that mentioned it, newest first: the date it was sent,
the feed, the post's first line and its link. A technique also finds its
sub-techniques: `T1059` finds a post about `T1059.001`, but `T1059.001` does not
find one that only says `T1059`. The AI analyst and MCP clients use the same
lookup (the `feedsearch` module), so a question about a CVE can bring up what the
feeds said about it.

It is switched on in the `Modules:` block:

```yaml
Modules:
  feedstore: "matterfeed-posts.db"
  feedstore_days: 365
  feedstore_private: []
```

- `feedstore` is the file. matterfeed writes it; MatterBot and the MCP server read
  it, so all three need the same path. Left out or `""`, there is no store: an
  existing `config.yaml` without this line keeps working as it did, and
  `@feedsearch` says that the store is switched off. In the container the file is
  in `/data`, next to the other state.
- `feedstore_days` is how long a post is kept. Older posts are deleted when
  matterfeed next stores a post, in the same transaction; a search already leaves
  them out.
- `feedstore_private`: see below.

**What is kept.** Only a post that mentions a CVE or a technique: anywhere in it,
its title, its description or its link. A post that goes to several channels is
kept once, and each entry of a batch (see [Batches](#batches)) on its own. For each
post the store has its text as it was posted, its link, the feed module, and the
time it was first sent. It does not have the channel: everyone who can run
`@feedsearch` can search every stored post, and the name of a channel can say more
than the post does. Nothing is kept on a feed's first run (it posts nothing), for a
post Mattermost did not take, or in debug mode.

**Feeds that log in.** Five feed modules log in to their source and can post what
only your own account can see: `wikijs`, `opencve`, `phishingcatcher`,
`ransomleak` and `variot`. Their posts are not kept unless you name the module in
`feedstore_private`. A module says it logs in with `LOGS_IN = True` in its
`defaults.py`; give a module of your own that logs in the same line. Removing a
module from `feedstore_private` does not delete what it stored: those posts go
when they are older than `feedstore_days`.

**Size.** A post takes about 1 KB, measured with posts that have the longest
description a feed post gets. At 50 stored posts a day, a year is about 20 MB.
matterfeed logs each run's new posts (`Stored   : <module> 3 post(s) in the feed
store ...`), which gives your own rate.

### Indicators from the article

A research post publishes its indicators in the article, not in the 400
characters of it that the feed post shows. For the feed modules you name in
`feedstore_articles`, matterfeed reads the article behind each post it sent and
keeps the indicators in it, so that `@feedsearch 185.196.9.74` finds the post:

```yaml
Modules:
  feedstore: "matterfeed-posts.db"
  feedstore_articles: [dfirreport, huntress, ciscotalos, harfanglab]
```

The answer says, for each post, whether the post itself names the value or only
its article. A value in an article is what its author wrote, not a finding of
MatterBot's: an article can name an address to say it is *not* malicious.

**What is kept.** Measured on the three newest articles of 23 feeds (63
articles, 1,070 values):

- Every hash (MD5, SHA1, SHA256), and the CVEs and ATT&CK techniques.
- An IP address, a domain or a URL **only when the author defanged it**
  (`185.196.9[.]74`, `evil[.]example`, `hxxps://`). Written plainly, a domain in
  an article was mostly code or prose (`subprocess.run`, `vb.net`,
  `wscript.shell.run`), a URL a reference to another report, and an IP address
  now and then a version number (`7.2.9.0`).
- A domain needs a real top-level domain even when defanged: authors defang file
  names too (`svchost[.]exe`).
- Never the article's own site, and never a value on one of the bundled MISP
  warninglists (below).
- An IPv6 address in its short lowercase form, and a URL with its scheme and
  host in lowercase. `@feedsearch` puts what it is asked in the same form, so
  `2001:DB8:0:0:0:0:0:1` finds an article that wrote `2001:db8::1`.

The article itself is not kept, only the values. A post that mentions nothing
and whose article named nothing is deleted again.

**Which feeds.** The setting is per module because most feeds have no indicators
in their articles. In the measurement, `dfirreport`, `harfanglab`, `huntress`,
`ciscotalos`, `breakglass`, `silentpush`, `r136a1` and `datadog` did. News sites
and vendors that build their pages with JavaScript gave next to nothing:
`securelist`, `elastic`, `ahnlab`, `morphisec`, `eclecticiq`, `gendigital`,
`sekoia`, `cybereason`, `netskope`, `jamf`, `cisco`, `googlesecurity` and
`microsoft`. matterfeed reads the page as the server sends it; it runs no
JavaScript.

A module that logs in to its source (`LOGS_IN = True`) or posts from leak sites
(`LEAK_SITE = True`: `ransomleak`, `ransomlook`) is never read,
even when named; matterfeed logs an error that says so. The text on a leak site
is the attackers'.

**When and how.** After each cycle has posted, matterfeed reads at most 30 queued
articles and starts none after 120 seconds; the rest wait for the next cycle. It
fetches each from the article's own site, with the User-Agent the feeds use:

- only `http` and `https` on ports 80 and 443, at a public address: a link (or a
  redirect, at most 3) to an address in your own network is refused;
- at most 4 MB of a page, read within 60 seconds;
- an article that cannot be read is tried again after an hour and after six
  hours, then given up; one that is gone (404, 410) or is no web page (a PDF) is
  given up at once. The post stays searchable by what it mentions itself.

matterfeed logs one line a cycle (`Articles : read 12, 230 indicator(s) kept, 1 to
try again, 0 given up ...`), and one for each article it could not read.

**Warninglists.** The values that are never kept come from
[MISP warninglists](https://github.com/MISP/misp-warninglists) (CC0), bundled in
`warninglists/`: the 10,000 most popular domains (Tranco), the domains of
security vendors' blogs, Microsoft's and Google's domains, the private, reserved,
documentation and multicast address ranges, the hashes of empty files and EICAR,
and hashes that turn up in IOC lists but are not malware. A listed domain is
matched exactly: `workers.dev` is on the list, `evil.workers.dev` is an indicator.
In the measurement, matching the subdomains of listed domains as well would have
dropped 76 values. 74 of them were subdomains of `workers.dev`, `trycloudflare.com`,
`nip.io`, `sslip.io` and Azure's `web.core.windows.net`, which attackers rent. The
other 2 were Microsoft's own login hosts, and those are kept as the price of the 74.
A URL is dropped when it points at a listed address range, or when it is no more
than a listed name (`https://www.bing.com/`). A file on a popular host
(`https://raw.githubusercontent.com/x/y.ps1`) is kept. `warninglists/update.py`
fetches the newest versions of the same lists; `warninglists/SOURCE` names the MISP
commit they came from. Without the lists, matterfeed reads no article at all.

**Size.** With these rules, the three newest articles of each of the eight
feeds above gave 937 values, 39 an article. A value takes about 0.1 KB in the
store: 5,000 posts with 30 values each took 18.7 MB, of which the posts
themselves about 3.8 MB. Twenty such articles a day would add about 30 MB a year.

## Failing feeds

A module that fails says so in the log, and the line that closes a cycle names
it. To hear about it without reading the log, name a channel in `config.yaml`:

```yaml
Modules:
  alerts:
    channel: "matterbot-admin"
    after: 6          # optional: cycles in a row; with timer: 600 that is an hour
```

A module is named once, when it has failed `after` cycles in a row, and once
more when it works again:

```
Feed modules that failed 6 cycles in a row: `netscaler`, `validin`. The matterfeed log says why.
Feed modules that work again: `certeu`.
```

The bot has to be in the channel. The counts are kept in memory: after a
restart a module is counted from zero. Without the block nothing is posted.

A feed that answers but has stopped publishing is not a failure here; that is
what `feed_health.py` finds.
