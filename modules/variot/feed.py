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

import datetime
import logging
import re
import requests
try:
    import feedutils
except ImportError:  # run directly (`python feed.py`): modules/ is not on the path
    import os
    import sys
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import feedutils
import unicodedata

log = logging.getLogger('MatterBot')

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
    count = 0
    stripchars = r'\_\+\=\/\"\'\\\/'
    regex = re.compile('[%s]' % stripchars)
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for VARIoT v1.0',
    }
    # Sent as it is written, like the variot command module does; without one
    # the API answers too, with a lower daily limit.
    key = getattr(settings, 'KEY', '')
    if key and '<' not in key:
        headers['Authorization'] = key
    try:
        history = feedutils.Seen(feedutils.seen_path(__file__, settings.HISTORY))
    except Exception:
        log.exception("variot feed: history init error")
        raise
    try:
        if history:
            session = requests.Session()
            before = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
            since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%S")
            url = f"{settings.URL}?limit={settings.ENTRIES}&before={before}&since={since}"
            with session.get(url=url, headers=headers, timeout=(10, 30)) as response:
                # Anything but the list is a failed fetch: say which, instead of
                # falling through to a name that was never bound.
                if response.status_code != 200:
                    raise RuntimeError(f'HTTP {response.status_code}')
                json_response = response.json()
        if 'results' in json_response:
            results = json_response['results']
            try:
                while count < settings.ENTRIES and count < len(results):
                    entry = results[count]
                    var = entry['id']
                    last_update = entry['last_update_date']
                    cve = entry['cve'] if 'cve' in entry else None
                    historyitem = (var,last_update)
                    if not history.seen(historyitem):
                        description = regex.sub('',unicodedata.normalize('NFKD',entry['description']['data'])).strip().replace('\n','. ')
                        if len(description)>400:
                            description = description[:396]+" ..."
                        link = f"https://www.variotdbs.pl/vuln/{var}/"
                        if 'cvss' in entry:
                            cvssv2 = entry['cvss']['data'][0]['cvssV2'][0]['baseScore'] if len(entry['cvss']['data'][0]['cvssV2']) else None
                            cvssv3 = entry['cvss']['data'][0]['cvssV3'][0]['baseScore'] if len(entry['cvss']['data'][0]['cvssV3']) else None
                            severity = entry['cvss']['data'][0]['severity'][0]['value'] if len(entry['cvss']['data'][0]['severity']) else None
                        else:
                            cvssv2 = None
                            cvssv3 = None
                            severity = None
                        content = settings.NAME + f": [{var}]({link}) "
                        if cve:
                            content += f"- CVE: `{cve}`"
                        if cvssv2:
                            content += f"- CVSSv2: `{cvssv2}`"
                        if cvssv3:
                            content += f"- CVSSv3: `{cvssv3}`"
                        if severity:
                            content += f"- Severity: `{severity}`"
                        content += f"\n>{description}\n"
                        for channel in settings.CHANNELS:
                            items.append([channel, content])
                        history.record(historyitem)
                    count += 1
            except IndexError:
                return items # No more items
            except Exception:
                log.exception("variot feed: item-processing error")
            return items
    except Exception:
        log.exception("variot feed: top-level error")
    return items

if __name__ == "__main__":
    for item in query():
        print(item)
