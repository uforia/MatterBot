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
import sys
from datetime import datetime

def importScore():
    running = os.path.abspath(__file__)
    cwd = os.path.abspath(os.path.join(os.path.dirname(running), '..'))
    if cwd not in sys.path:
        sys.path.append(cwd)
    from opencve.defaults import ADVISORYTHRESHOLD # Import threshold score from opencve module
    return ADVISORYTHRESHOLD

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
    year = datetime.now().year
    errors = []
    for i, URL in enumerate(settings.URLS):
        if i == 1:
            URL = URL + f"{year}/"
        try:
            feed = feedutils.parse(URL, agent='MatterBot RSS Automation 1.0')
        except Exception as e:
            errors.append((URL, str(e)))
            continue
        count = 0
        stripchars = '`\\[\\]\'\"'
        regex = re.compile('[%s]' % stripchars)
        while count < settings.ENTRIES:
            try:
                title = feed.entries[count].title
                link = feed.entries[count].link
                threshold = importScore()
                if len(feed.entries[count].description):
                    description = regex.sub('',bs4.BeautifulSoup(feed.entries[count].description,'lxml').get_text("\n")).strip().replace('\n','. ')
                    try:
                        cvss = float(description[13:16]) # Filter for upcoming advisory
                    except ValueError:
                        score = re.search(r'\b\d+\.\d+\b', description) # Filter for published advisory
                        cvss = float(score.group())
                if cvss >= threshold:
                    content = settings.NAME + ': [' + title + f' - CVSS: `{cvss}`' + '](' + link + ')'
                    for channel in settings.CHANNELS:
                        items.append([channel, content])
                count+=1
            except IndexError:
                return feedutils.result(items, errors) # No more items
    return feedutils.result(items, errors)

if __name__ == "__main__":
    print(query())
