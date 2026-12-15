#!/usr/bin/env python3

from commands import cmdutils
import datetime
import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging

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

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _is_set(value):
    """A setting that holds a value: not empty, and not the placeholder from defaults.py."""
    return bool(value) and '<' not in str(value)


def _credentials(opencve):
    """(headers, auth) for a request to OpenCVE, and the names of the settings still to set.

    An organization API token goes in `Authorization: Bearer`. Without one, the user
    name and password go in basic authentication, for an instance from before tokens.
    """
    if _is_set(opencve.get('token')):
        return {'Authorization': 'Bearer %s' % opencve['token']}, None, []
    missing = [name for name in ('username', 'password') if not _is_set(opencve.get(name))]
    if not missing:
        return {}, (opencve['username'], opencve['password']), []
    if len(missing) == 2:
        missing = ['token']
    return {}, None, missing


@cmdutils.ai_accepts(cmdutils.CVE)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # Methods to query the current API account info (credits etc.)
    stripchars = '`\n\r\'\"'
    regex = re.compile('[%s]' % stripchars)
    messages = []
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for OpenCVE v1.0',
    }
    querytypes = ('cve', 'search')
    # The placeholders from defaults.py are not an instance or an account: the
    # request went to the host `<your-OpenCVE-instance>`.
    authheaders, auth, unset = _credentials(settings.APIURL['opencve'])
    if not _is_set(settings.APIURL['opencve'].get('url')):
        unset.insert(0, 'url')
    if unset:
        return {'messages': [{'text': 'OpenCVE is not configured. Set `%s` in `settings.py`.' % '`, `'.join(unset)}]}
    # The credentials go to OpenCVE only, never to FIRST's EPSS API.
    opencveheaders = {**headers, **authheaders}
    try:
        if len(params) == 0:
            messages.append({'text': 'OpenCVE: you need to specify one of `%s`!' % ('`, `'.join(querytypes),)})
        else:
            querytype = params[0].lower()
            if querytype not in querytypes and len(params) == 1 and cmdutils.classify(params[0])[1] == cmdutils.CVE:
                # A bare CVE identifier, with no query type: what the AI analyst
                # sends, and a shortcut for people.
                querytype, params = 'cve', ['cve', params[0]]
            if querytype not in querytypes:
                messages.append({'text': 'OpenCVE: you need to specify one of `%s`!' % ('`, `'.join(querytypes),)})
            else:
                if len(params) < 2:
                    messages.append({'text': 'OpenCVE: you need to specify something to look up!'})
                else:
                    params = params[1:]
                    keywords = []
                    cves = []
                    severities = set()
                    if querytype == 'search':
                        severity = ''
                        for param in params:
                            if 'cvss:' in param:
                                severities.add(param.split('cvss:')[1:][0].lower())
                            else:
                                keywords.append(param)
                        if not len(keywords):
                            messages.append({'text': 'OpenCVE: you need to specify something to look up!'})
                        else:
                            session = requests.Session()
                            url = settings.APIURL['opencve']['url']+'/cve?search=%s' % (keywords[0],)
                            json_response = None
                            while True:
                                if len(severities):
                                    url += '&cvss=%s' % ','.join(severities)
                                with session.get(url, headers=opencveheaders, auth=auth, timeout=(10, 30)) as response:
                                    if response.status_code == 200:
                                        json_response = response.json()
                                        for cve in json_response['results']:
                                            id = cve['cve_id']
                                            creation = cve['created_at']
                                            updated = cve['updated_at']
                                            desc = regex.sub('',cve['description'])
                                            vector = None
                                            epss = "-"
                                            percentile = "-"
                                            cveurl = settings.APIURL['opencve']['url']+'/cve/%s' % (id,)
                                            with session.get(cveurl, headers=opencveheaders, auth=auth, timeout=(10, 30)) as response:
                                                cvedetails = response.json()
                                                cvss = 0.0
                                                vector = 'N/A'
                                                for cvssversion in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0'):
                                                    if cvssversion in cvedetails['metrics']:
                                                        cvssdata = cvedetails['metrics'][cvssversion]
                                                        if len(cvssdata['data']):
                                                            cvss = cvssdata['data']['score']
                                                            vector = cvssdata['data']['vector']
                                                            break
                                            epssurl = f"https://api.first.org/data/v1/epss?cve={id}"
                                            with session.get(epssurl, headers=headers, timeout=(10, 30)) as epssresponse:
                                                if epssresponse.status_code == 200:
                                                    epssdetails = epssresponse.json()
                                                    if 'status-code' in epssdetails:
                                                        if epssdetails['status-code'] == 200:
                                                            if len(epssdetails['data']):
                                                                epss = str(round(float(epssdetails['data'][0]['epss']),4)*100)+"%"
                                                                percentile = str(round(float(epssdetails['data'][0]['percentile']),4)*100)+"%"
                                            cves.append({
                                                'CVE ID': id,
                                                'Created At': creation,
                                                'Last Update': updated,
                                                'Description': desc,
                                                'CVSS': cvss,
                                                'EPSS': epss,
                                                'Percentile': percentile,
                                                'Vector': vector,
                                                'URL': settings.APIURL['opencve']['url'].replace('/api','')+'/cve/%s' % (id,)
                                            })
                                if 'next' in json_response:
                                    if json_response['next']:
                                        url = json_response['next'].replace('http://', 'https://')
                                    else:
                                        break
                    if querytype == 'cve':
                        cve = params[0].lower()
                        if 'cve-' not in cve:
                            cve = 'CVE-'+cve
                        cve = cve.upper()
                        url = settings.APIURL['opencve']['url']+'/cve/%s' % (cve,)
                        session = requests.Session()
                        with session.get(url, headers=opencveheaders, auth=auth, timeout=(10, 30)) as response:
                            if response.status_code == 200:
                                cvedetails = response.json()
                                cvss = 0.0
                                epss = "-"
                                percentile = "-"
                                vector = 'N/A'
                                id = cvedetails['cve_id']
                                creation = cvedetails['created_at']
                                updated = cvedetails['updated_at']
                                desc = regex.sub('',cvedetails['description'])
                                for cvssversion in ('cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0'):
                                    if cvssversion in cvedetails['metrics']:
                                        cvssdata = cvedetails['metrics'][cvssversion]
                                        if len(cvssdata['data']):
                                            cvss = cvssdata['data']['score']
                                            epssurl = f"https://api.first.org/data/v1/epss?cve={id}"
                                            with session.get(epssurl, headers=headers, timeout=(10, 30)) as epssresponse:
                                                if epssresponse.status_code == 200:
                                                    epssdetails = epssresponse.json()
                                                    if 'status-code' in epssdetails:
                                                        if epssdetails['status-code'] == 200:
                                                            if len(epssdetails['data']):
                                                                epss = str(round(float(epssdetails['data'][0]['epss']),4)*100)+"%"
                                                                percentile = str(round(float(epssdetails['data'][0]['percentile']),4)*100)+"%"
                                            vector = cvssdata['data']['vector']
                                            break
                                cves.append({
                                    'CVE ID': id,
                                    'Created At': creation,
                                    'Last Update': updated,
                                    'Description': desc,
                                    'CVSS': cvss,
                                    'EPSS': epss,
                                    'Percentile': percentile,
                                    'Vector': vector,
                                    'URL': settings.APIURL['opencve']['url'].replace('/api','')+'/cve/%s' % (id,)
                                })
                            else:
                                messages.append({'text': 'The specified CVE `%s` could not be found.' % (cve,)})
                    if len(cves):
                        cves = sorted(cves, key=lambda v: v['Last Update'], reverse=True)
                        count = 0
                        fields = ('CVE ID', 'Description', 'CVSS', 'EPSS', 'Percentile', 'Vector', 'Created At', 'Last Update')
                        if len(cves)>10:
                            text = '**OpenCVE results for `%s %s`: %d found, displaying newest 10**\n' % (querytype,' '.join(params),len(cves))
                        else:
                            text = '**OpenCVE results for `%s %s`: %d found**\n' % (querytype,' '.join(params),len(cves))
                        text += '\n'
                        for field in fields:
                            text += '| %s ' % (field,)
                        text += '|\n'
                        for field in fields:
                            if field in ('CVE ID', 'CVSS', 'EPSS', 'Percentile', 'Created At', 'Last Update'):
                                text += '| -: '
                            else:
                                text += '| :- '
                        text += '|\n'
                        while count < 10 and count < len(cves):
                            cve = cves[count]
                            for field in fields:
                                if field in ('CVE ID',):
                                    # A link only for an ID that is a CVE ID.
                                    if re.fullmatch(r'CVE-\d{4}-\d+', str(cve[field]), re.IGNORECASE):
                                        text += '| [%s](%s) ' % (cve[field],cve['URL'])
                                    else:
                                        text += '| `%s` ' % (_cell(cve[field]),)
                                else:
                                    if field in cve:
                                        text += '| `%s` ' % (_cell(cve[field]),)
                                    else:
                                        text += '| `-` '
                            text += '|\n'
                            count += 1
                        text += '\n\n'
                        if len(cves)>10:
                            opencvecsv = ''
                            opencvecsv += '"'+'","'.join(fields)+'"\n'
                            for cve in cves:
                                for field in fields:
                                    if field in ('CVE ID',):
                                        opencvecsv += '"=HYPERLINK(""%s"";""%s"")",' % (cve['URL'],cve[field])
                                    else:
                                        if field in cve:
                                            opencvecsv += '"%s",' % (cve[field],)
                                        else:
                                            opencvecsv += '"-",'
                                opencvecsv = opencvecsv.strip(',')+'\n'
                            messages.append({'text': text, 'uploads': [{'filename': 'opencve-'+querytype+'-'+datetime.datetime.now().strftime('%Y%m%dT%H%M%S')+'.csv', 'bytes': opencvecsv}]})
                        else:
                            messages.append({'text': text})
    except Exception:
        log.exception("opencve module error")
        messages.append({'text': 'The OpenCVE lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
