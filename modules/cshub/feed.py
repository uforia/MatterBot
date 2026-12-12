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
import re
import requests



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
    headers = {
        'User-Agent': 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:15.0) Gecko/20100101 Firefox/15.0.1',
        'Content-type': 'application/rss+xml',
    }
    items = []
    errors = []
    for category in settings.CATEGORIES:
        try:
            with requests.get("https://www.cshub.com/rss/categories/"+category,headers=headers, timeout=(10, 30)) as response:
                response.raise_for_status()
                feed = feedutils.parse(response.content)
                count = 0
                stripchars = '`\\[\\]\'\"'
                regex = re.compile('[%s]' % stripchars)
                while count < settings.ENTRIES:
                    try:
                        title = feed.entries[count].title
                        link = feed.entries[count].link
                        content = settings.NAME + ': [' + title + '](' + link + ')'
                        if len(feed.entries[count].get('description', '')):
                            description = regex.sub('',bs4.BeautifulSoup(feed.entries[count].description,'lxml').get_text("\n")).strip().replace('\n','. ')
                            if len(description)>400:
                                description = description[:396]+' ...'
                            content += '\n>'+description+'\n'
                        for channel in settings.CHANNELS:
                            items.append([channel, content])
                        count+=1
                    except IndexError:
                        return feedutils.result(items, errors) # No more items
        except Exception as e:
            errors.append((category, str(e)))
    return feedutils.result(items, errors)

if __name__ == "__main__":
    print(query())
