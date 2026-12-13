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
from concurrent.futures import ThreadPoolExecutor
try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils
import re
import requests


# How many advisory pages are fetched at the same time when FILTER is on.
PAGE_WORKERS = 5


def importScore():
    # opencve's threshold score, or feedutils' own when modules/opencve is not installed.
    return feedutils.advisory_threshold()

def checkPage(link):
    """The CVSS scores on an advisory page, as the page writes them; [] when it has none.

    Raises requests.exceptions.RequestException when the page cannot be fetched:
    "the page has no score" and "the page could not be read" are different answers.
    """
    with requests.Session() as session:
        response = session.get(link, headers={'User-Agent': 'MatterBot RSS Automation 1.0'}, timeout=(10, 30))
        response.raise_for_status()
        data = bs4.BeautifulSoup(response.content, "html.parser")
    scores = []
    for row in data.select('table.outbreak-alert-table tr'):
        columns = row.find_all("td")
        if len(columns) >= 3 and "CVSS Rating" in columns[1].text:
            scores.append(columns[2].text.strip())
    scores += [anchor.text.strip() for anchor in data.select('td a[href^=" https://nvd.nist.gov/"]')]
    return scores

def highestScore(scores):
    """The highest of `scores` that reads as a CVSS score (0-10), or None when none does."""
    parsed = []
    for score in scores:
        try:
            value = float(score)
        except (TypeError, ValueError):
            continue
        if 0 <= value <= 10:
            parsed.append(value)
    return max(parsed, default=None)

def pageScores(links):
    """{link: (highest score or None, why the page could not be read or None)}."""
    def look(link):
        try:
            return highestScore(checkPage(link)), None
        except requests.exceptions.RequestException as e:
            return None, f'CVSS page not fetched, entry held back: {e}'

    if not links:
        return {}
    with ThreadPoolExecutor(max_workers=min(len(links), PAGE_WORKERS)) as pool:
        return dict(zip(links, pool.map(look, links)))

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
    errors = []
    threshold = importScore() if settings.FILTER else None
    post_unscored = getattr(settings, 'POST_UNSCORED', True)
    stripchars = '`\\[\\]\'\"'
    regex = re.compile('[%s]' % stripchars)
    for URL in settings.URLS:
        try:
            feed = feedutils.parse(str(URL), agent='MatterBot RSS Automation 1.0')
            entries = feed.entries[:settings.ENTRIES]
            scores = pageScores([entry.link for entry in entries]) if settings.FILTER else {}
            for entry in entries:
                title = entry.title
                link = entry.link
                content = settings.NAME + ': [' + title
                if settings.FILTER:
                    score, failure = scores[link]
                    if failure:
                        # Not posted and not dropped: the entry is judged again on the next run.
                        errors.append((link, failure))
                        continue
                    if score is None:
                        if not post_unscored:
                            continue
                    elif score < threshold:
                        continue
                    else:
                        content += f' - CVSS: `{score}`'
                content += '](' + link + ')'
                if len(entry.description):
                    description = regex.sub('',bs4.BeautifulSoup(entry.description,'lxml').get_text("\n")).strip().replace('\n','. ')
                    if len(description)>400:
                        description = description[:396]+' ...'
                    content += '\n>'+description+'\n'
                for channel in settings.CHANNELS:
                    items.append([channel, content])
        except Exception as e:
            errors.append((URL, str(e)))
            continue
    return feedutils.result(items, errors)

if __name__ == "__main__":
    print(query())
