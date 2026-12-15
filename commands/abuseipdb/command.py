#!/usr/bin/env python3

import collections
import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging
from commands import cmdutils

log = logging.getLogger('MatterBot')
_pkg = __package__ or Path(__file__).parent.name
def _load(module_name):
    try:
        return import_module(f".{module_name}", package=_pkg)
    except ModuleNotFoundError:
        try:
            return import_module(module_name)
        except ModuleNotFoundError:
            return None
_defaults = _load("defaults")
_settings = _load("settings")
_settings_dict = {
    k: v
    for mod in (_defaults, _settings)
    if mod
    for k, v in vars(mod).items()
    if not k.startswith("__")
}
settings = SimpleNamespace(**_settings_dict)
### Loader end, actual module functionality starts here

# CIDR: netblocks are looked up via the check-block endpoint, single addresses via check.

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')

@cmdutils.handles(cmdutils.IP, cmdutils.IPV6, cmdutils.CIDR)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    if len(params)>0:
        query = params[0].replace('[', '').replace(']', '')
        maxAge = params[1] if len(params)>1 else None
        querytypes = ('ipAddress', 'network')
        try:
            messages = []
            data = None
            if '/' in query:
                ip,netblock = query.split('/')[0],query.split('/')[1]
                url = settings.APIURL['abuseipdb']['url']+'check-block'
                querytype = 'network'
            else:
                ip = query
                url = settings.APIURL['abuseipdb']['url']+'check'
                querytype = 'ipAddress'
            if not re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-9]*)?$", ip) and \
               not re.search(r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))", ip):
                return
            elif querytype in querytypes:
                if not settings.APIURL['abuseipdb']['key']:
                    messages.append({'text': 'Error: the AbuseIPDB module requires a valid API key.'})
                else:
                    headers = {
                        'Accept': 'application/json',
                        'Key': settings.APIURL['abuseipdb']['key'],
                        'Content-Type': settings.CONTENTTYPE,
                    }
                    querystring = {'verbose': True}
                    if querytype == 'network':
                        querystring[querytype] = ip+'/'+netblock
                    if querytype == 'ipAddress':
                        querystring[querytype] = ip
                    if maxAge:
                        querystring['maxAgeInDays'] = maxAge
                    with requests.get(url,headers=headers,params=querystring, timeout=(10, 30), allow_redirects=False) as response:
                        json_response = response.json()
                        if 'data' in json_response:
                            reportCategories = {
                                '1': 'DNS compromise',
                                '2': 'DNS poisoning',
                                '3': 'Order fraud',
                                '4': 'DDoS',
                                '5': 'FTP brute-force',
                                '6': 'Ping of death',
                                '7': 'Phishing',
                                '8': 'VoIP fraud',
                                '9': 'Open proxy',
                                '10': 'Web spam',
                                '11': 'Email spam',
                                '12': 'Blog spam',
                                '13': 'VPN',
                                '14': 'Portscan',
                                '15': 'Hacking',
                                '16': 'SQLi',
                                '17': 'Spoofing',
                                '18': 'Brute-force',
                                '19': 'Web bot',
                                '20': 'Infected host',
                                '21': 'Web attack',
                                '22': 'SSH abuse',
                                '23': 'IoT targeted',
                            }
                            data = json_response['data']
                            message = f'**AbuseIPDB lookup for {querystring[querytype]}**'
                            if maxAge:
                                message += f' ({maxAge} days)'
                            message += '\n\n'
                            if querytype == 'ipAddress':
                                fieldmap = collections.OrderedDict({
                                    'ipAddress': 'IP Address',
                                    'hostnames': 'Hostnames',
                                    'usageType': 'Usage',
                                    'isp': 'ISP',
                                    'countryCode': 'Country',
                                    'abuseConfidenceScore': 'Abuse (%)',
                                    'isWhitelisted': 'White-/Blacklisted',
                                    'isTor': 'TOR',
                                    'lastReportedAt': 'Last reported at',
                                    'totalReports': '# Reports',
                                    'reports': 'Reported for',
                                })
                                for field in fieldmap:
                                    if field in data:
                                        message += f'| {fieldmap[field]} '
                                message += '|\n'
                                for field in fieldmap:
                                    if field in data:
                                        if field in ('ipAddress','countryCode','abuseConfidenceScore','isWhitelisted','isTor','totalReports','lastReportedAt'):
                                            message += '| -: '
                                        else:
                                            message += '| :- '
                                message += '|\n'
                                for field in fieldmap:
                                    if field in data:
                                        value = data[field]
                                        if field == 'countryCode':
                                            # AbuseIPDB has no country for an address that is not public (10.0.0.1, ::1).
                                            value = ':flag-'+value.lower()+':' if isinstance(value, str) and re.fullmatch(r'[A-Za-z]{2}', value) else '-'
                                        elif field == 'isTor':
                                            if value:
                                                value = ':onion:'
                                            else:
                                                value = '-'
                                        elif field == 'hostnames':
                                            if value and len(value)>0:
                                                value = '`'+'`, `'.join(_cell(hostname) for hostname in value)+'`'
                                            else:
                                                value = '-'
                                        elif field == 'isWhitelisted':
                                            if value:
                                                value = ':waving_white_flag:'
                                            elif value is None:
                                                value = ':grey_question:'
                                            elif value is False:
                                                value = ':waving_black_flag:'
                                        elif field == 'reports':
                                            uniquecats = set()
                                            for report in data[field] or []:
                                                if report:
                                                    if 'categories' in report:
                                                        categories = report['categories']
                                                        for category in categories:
                                                            uniquecats.add(reportCategories.get(str(category), str(category)))
                                            if len(uniquecats):
                                                value = '`'+'`, `'.join(_cell(category) for category in sorted(uniquecats))+'`'
                                            else:
                                                value = '-'
                                        else:
                                            if isinstance(value,int) or isinstance(value,float):
                                                value = '`'+str(value)+'`'
                                            elif value:
                                                if len(value):
                                                    value = '`'+_cell(value)+'`'
                                            else:
                                                value = '`-`'
                                        message += f'| {value} '
                                message += '|\n'
                                message += '\n\n'
                                messages.append({'text': message})
                            if querytype == 'network':
                                fieldmap = collections.OrderedDict({
                                    'networkAddress': 'Netblock',
                                    'numPossibleHosts': '# Hosts',
                                    'addressSpaceDesc': 'Usage',
                                    'reportedAddress': '# Reports',
                                })
                                for field in fieldmap:
                                    if field in data:
                                        message += f'| {fieldmap[field]} '
                                message += '|\n'
                                for field in fieldmap:
                                    if field in data:
                                        if field in ('networkAddress','numPossibleHosts','reports'):
                                            message += '| -: '
                                        else:
                                            message += '| :- '
                                message += '|\n'
                                numreports = 0
                                for field in fieldmap:
                                    if field in data:
                                        value = data[field]
                                        if field == 'reportedAddress':
                                            for report in data[field]:
                                                numreports += report['numReports']
                                            value = '`'+str(numreports)+'`'
                                        else:
                                            if isinstance(value,int) or isinstance(value,float):
                                                value = '`'+str(value)+'`'
                                            elif value:
                                                if len(value):
                                                    value = '`'+_cell(value)+'`'
                                            else:
                                                value = '`-`'
                                        message += f'| {value} '
                                message += '|\n'
                                message += '\n\n'
                                messages.append({'text': message})
        except Exception:
            log.exception("abuseipdb module error")
            messages.append({'text': 'The AbuseIPDB lookup failed; see the bot log for details.'})
        finally:
            return {'messages': messages}