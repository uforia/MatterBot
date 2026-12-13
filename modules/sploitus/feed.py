#!/usr/bin/env python3

# Every module must set the CHANNELS variable to indicate where information should be sent to in Mattermost
#
# Every module must implement the query() function.
# This query() function is called by the main worker and has only one parameter: the number of historic
# items that should be returned in the list.
#
# Every module must return a list [...] with 0, 1 ... n entries
# of 2-tuples: ('<channel>', '<content>')
#
# <channel>: basically the destination channel in Mattermost, e.g. 'Newsfeed', 'Incident', etc.
# <content>: the content of the message, MD format possible

import bs4
try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils
import os
import re
import requests
import sys

_CVE_RE = re.compile(r'CVE-\d{4}-\d{4,}', re.I)
_CVSS_RE = re.compile(r'CVSS\s+(\d{1,2}(?:\.\d)?)')
_SUFFIX = ' exploit'


def entry_title(title):
    """The feed's title without the ' exploit' some of its titles end in.

    This was `title[:-8]` for every title. The feed also has titles that do not
    end that way ("Exploit for CVE-2025-64714"), and those lost their last
    eight characters.
    """
    title = ' '.join((title or '').split())
    if title.lower().endswith(_SUFFIX):
        title = title[:-len(_SUFFIX)]
    return title


def entry_facts(title, description):
    """(the CVEs the description names that the title does not, the CVSS score in it or None)."""
    description = description or ''
    named = {cve.upper() for cve in _CVE_RE.findall(title or '')}
    cves = []
    for cve in _CVE_RE.findall(description):
        cve = cve.upper()
        if cve not in named and cve not in cves:
            cves.append(cve)
    score = _CVSS_RE.search(description)
    return cves, (score.group(1) if score else None)


def entry_post(name, title, link, cves, score):
    """One post: the title as a link, then what the title does not say."""
    # A title is another site's text inside our link: it may not close the link.
    label = entry_title(title).replace('[', '(').replace(']', ')')
    content = f'{name}: [{label}]({link})'
    extra = [f'`{cve}`' for cve in cves]
    if score:
        extra.append(f'CVSS `{score}`')
    if extra:
        content += ' - ' + ', '.join(extra)
    return content


def importScore():
    # opencve's threshold score, or feedutils' own when modules/opencve is not installed.
    return feedutils.advisory_threshold()

def checkPage(link):
    try:
        with requests.Session() as session: 
            response = session.get(link, headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                }, timeout=(10, 30))
                # 'User-Agent': 'MatterBot RSS Automation 1.0'
            response.raise_for_status()
            data = bs4.BeautifulSoup(response.content, "html.parser")
            matches = data.select('div.tile-subtitle.text-gray') # Check if feed url contains CVSS property on page 
    except requests.exceptions.RequestException:
        matches = False
    return matches

def query(settings=None):
    if settings:
        try:
            from types import SimpleNamespace
            settings = SimpleNamespace(**settings)
        except:
            pass
    else:
        import defaults as settings
        try:
            import settings as _override
            settings.__dict__.update({k: v for k, v in vars(_override).items() if not k.startswith('__')})
        except ImportError:
            pass
    items = []
    feed = feedutils.parse(settings.URL, agent='MatterBot RSS Automation 1.0')
    count = 0
    while count < settings.ENTRIES:
        try:
            content = None
            title = feed.entries[count].title
            link = feed.entries[count].link
            # The feed's description names the CVE and the score:
            # "Proof-of-concept exploit for CVE-2023-3452. CVSS 9.8."
            cves, score = entry_facts(title, feed.entries[count].get('description', ''))
            if settings.FILTER:
                THRESHOLD = importScore()
                if score is None:
                    # No score in the feed: read it from the entry's page, as before.
                    matches = checkPage(link)
                    scores = [found.text.strip()[-3:] for found in matches] if matches else []
                else:
                    scores = [score]
                # An entry without any score is posted; one with a score has to meet the threshold.
                wanted = not scores
                for value in scores:
                    try:
                        if float(value) >= THRESHOLD:
                            wanted = True
                    except ValueError:
                        wanted = True
                if wanted:
                    content = entry_post(settings.NAME, title, link, cves, score or ''.join(scores))
            else:
                content = entry_post(settings.NAME, title, link, cves, score)
            if content:
                for channel in settings.CHANNELS:
                    items.append([channel, content])
            count += 1
        except IndexError:
            return items # No more items
    return items

if __name__ == "__main__":
    print(query())
