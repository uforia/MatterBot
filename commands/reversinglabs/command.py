#!/usr/bin/env python3

from commands import cmdutils
import collections
import concurrent.futures
import datetime
import re
import requests
from concurrent.futures import ThreadPoolExecutor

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

def checkIP(value):
    return True if re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-65535]*)?$", value) or \
        re.search(r"^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$", value) else False

def checkHash(value):
    return True if (checkMD5(value) or checkSHA1(value) or checkSHA256(value) or checkSHA512(value)) else False

def checkHost(value):
    return True if re.search(r"^(((?!\-))(xn\-\-)?[a-z0-9\-_]{0,61}[a-z0-9]{1,1}\.)*(xn\-\-)?([a-z0-9\-]{1,61}|[a-z0-9\-]{1,30})\.[a-z]{2,}$", value) else False

def checkURL(value):
    return True if re.search(r"^http(s)?://", value) else False

def checkMD5(value):
    return True if re.search(r"^[A-Fa-f0-9]{32}$", value) else False

def checkSHA1(value):
    return True if re.search(r"^[A-Fa-f0-9]{40}$", value) else False

def checkSHA256(value):
    return True if re.search(r"^[A-Fa-f0-9]{64}$", value) else False

def checkSHA512(value):
    return True if re.search(r"^[A-Fa-f0-9]{128}$", value) else False

@cmdutils.ai_accepts(cmdutils.IP, cmdutils.IPV6, cmdutils.DOMAIN, cmdutils.URL, cmdutils.MD5, cmdutils.SHA1, cmdutils.SHA256)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    messages = []
    try:
        a1kheaders = {
            'accept': 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'MatterBot ReversingLabs API integration',
            'Authorization': f"Token {settings.APIURL['a1000']['key']}",
        }
        ticheaders = {
            'accept': 'application/json',
            'Content-Type': 'application/json',
            'User-Agent': 'MatterBot ReversingLabs API integration',
        }
        querytype = None
        if len(params)>0:
            querytypes = ('ip', 'host', 'url', 'hash')
            querytype = params[0].lower()
            if querytype in querytypes:
                query = params[1].lower()
            else:
                query = params[0].lower()
                if checkIP(querytype):
                    querytype = 'ip'
                    a1kendpoint = 'https://a1000.reversinglabs.com/api/network-threat-intel/ip/'
                elif checkHost(querytype):
                    querytype = 'host'
                    a1kendpoint = 'https://a1000.reversinglabs.com/api/network-threat-intel/domain/'
                elif checkURL(querytype):
                    querytype = 'url'
                    a1kendpoint = 'https://a1000.reversinglabs.com/api/network-threat-intel/url/'
                elif checkHash(querytype):
                    querytype = 'hash'
                    a1kendpoint = 'https://a1000.reversinglabs.com/api/samples/v2/list/details/'
                    ticendpoint = 'https://data.reversinglabs.com/api/databrowser/malware_presence/query'
        if querytype:
            if querytype == 'url':
                a1kendpoint += f"?url={query}"
                with requests.get(url=a1kendpoint, headers=a1kheaders, timeout=(10, 30)) as response:
                    if response.status_code in (200,):
                        results = response.json()
                        if 'analysis' in results:
                            analysis = results['analysis']
                            if 'top_threats' in analysis:
                                top_threats = analysis['top_threats']
                                if len(top_threats):
                                    threat_fields = {
                                        'risk_score': 'Risk',
                                        'files_count': 'Count',
                                        'threat_name': 'Name',
                                    }
                                    first_analysis = analysis['first_analysis'] if 'first_analysis' in analysis else None
                                    message = f"**ReversingLabs URL Analysis**: `{_cell(query)}`"
                                    if first_analysis:
                                        message += f"**First Seen**: `{_cell(first_analysis)}`"
                                    message += "\n\n"
                                    for threat_field in threat_fields:
                                        message += f"| {threat_fields[threat_field]} "
                                    message += "|\n"
                                    for threat_field in threat_fields:
                                        message += "| :- "
                                    message += "|\n"
                                    for top_threat in top_threats:
                                        for threat_field in threat_fields:
                                            message += f"| `{_cell(top_threat[threat_field])}` "
                                        message += "|\n"
                                    message += "\n\n"
                                    messages.append({'text': message})
                        if 'third_party_reputations' in results:
                            if 'statistics' in results['third_party_reputations']:
                                message = f"| **ReversingLabs Third Party Results** | **Query**: `{_cell(query)}` |\n"
                                message += '| :- | :- |\n'
                                malicious = results['third_party_reputations']['statistics']['malicious']
                                suspicious = results['third_party_reputations']['statistics']['suspicious']
                                clean = results['third_party_reputations']['statistics']['clean']
                                undetected = results['third_party_reputations']['statistics']['undetected']
                                total = results['third_party_reputations']['statistics']['total']
                                message += f"| **Statistics** | Total: `{_cell(total)}` |\n"
                                message += f"| **Undetected** | `{_cell(undetected)}` |\n"
                                message += f"| **Clean** | `{_cell(clean)}` |\n"
                                message += f"| **Suspicious** | `{_cell(suspicious)}` |\n"
                                message += f"| **Malicious** | `{_cell(malicious)}` |\n"
                                message += "\n\n"
                                messages.append({'text': message})
                        if 'classification' in results:
                            classification = results['classification']
                            message = f"**ReversingLabs Classification:** `{_cell(classification)}`"
                            if 'threat_level' in results:
                                threat_level = results['threat_level']
                                message += f" **Threat Level**: `{_cell(threat_level)}`"
                            if 'reason' in results:
                                reason = results['reason'].replace('_', ' ').title()
                                message += f" **Reason**: `{_cell(reason)}`"
                            messages.append({'text': message})
            if querytype == 'host':
                a1kendpoint += f"{query}/"
                with requests.get(url=a1kendpoint, headers=a1kheaders, timeout=(10, 30)) as response:
                    if response.status_code in (200,):
                        results = response.json()
                        if 'top_threats' in results:
                            top_threats = results['top_threats']
                            if len(top_threats):
                                threat_fields = {
                                    'risk_score': 'Risk',
                                    'files_count': 'Count',
                                    'threat_name': 'Name',
                                }
                                message = f"**ReversingLabs Top Threats**: `{_cell(query)}`\n\n"
                                for threat_field in threat_fields:
                                    message += f"| {threat_fields[threat_field]} "
                                message += "|\n"
                                for threat_field in threat_fields:
                                    message += "| :- "
                                message += "|\n"
                                for top_threat in top_threats:
                                    for threat_field in threat_fields:
                                        message += f"| `{_cell(top_threat[threat_field])}` "
                                    message += "|\n"
                                message += "\n\n"
                                messages.append({'text': message})
                        if 'third_party_reputations' in results:
                            if 'statistics' in results['third_party_reputations']:
                                message = f"| **ReversingLabs Third Party Results** | **Query**: `{_cell(query)}` |\n"
                                message += '| :- | :- |\n'
                                malicious = results['third_party_reputations']['statistics']['malicious']
                                suspicious = results['third_party_reputations']['statistics']['suspicious']
                                clean = results['third_party_reputations']['statistics']['clean']
                                undetected = results['third_party_reputations']['statistics']['undetected']
                                total = results['third_party_reputations']['statistics']['total']
                                message += f"| **Statistics** | Total: `{_cell(total)}` |\n"
                                message += f"| **Undetected** | `{_cell(undetected)}` |\n"
                                message += f"| **Clean** | `{_cell(clean)}` |\n"
                                message += f"| **Suspicious** | `{_cell(suspicious)}` |\n"
                                message += f"| **Malicious** | `{_cell(malicious)}` |\n"
                                message += "\n\n"
                                messages.append({'text': message})
                        if 'last_dns_records' in results:
                            last_dns_records = results['last_dns_records']
                            message = f"**ReversingLabs DNS Results**: `{_cell(query)}`\n\n"
                            message += "| **Type** | **Value** | **Resolver** |\n"
                            message += '| :- | :- | :- |\n'
                            for last_dns_record in last_dns_records:
                                message += (f"| `{_cell(last_dns_record['type'])}` | `{_cell(last_dns_record['value'])}` "
                                            f"| `{_cell(last_dns_record['provider'])}` |\n")
                            message += '\n\n'
                            messages.append({'text': message})
                        if 'last_dns_records_time' in results:
                            messages.append({'text': f"**Last ReversingLabs DNS record resolution:** `{_cell(results['last_dns_records_time'])}`\n"})
            if querytype == 'ip':
                a1kendpoint += f"{query}/report/"
                with requests.get(url=a1kendpoint, headers=a1kheaders, timeout=(10, 30)) as response:
                    if response.status_code in (200,):
                        results = response.json()
                        if 'top_threats' in results:
                            top_threats = results['top_threats']
                            if len(top_threats):
                                threat_fields = {
                                    'risk_score': 'Risk',
                                    'files_count': 'Count',
                                    'threat_name': 'Name',
                                }
                                message = f"**ReversingLabs Top Threats**: `{_cell(query)}`\n\n"
                                for threat_field in threat_fields:
                                    message += f"| {threat_fields[threat_field]} "
                                message += "|\n"
                                for threat_field in threat_fields:
                                    message += "| :- "
                                message += "|\n"
                                for top_threat in top_threats:
                                    for threat_field in threat_fields:
                                        message += f"| `{_cell(top_threat[threat_field])}` "
                                    message += "|\n"
                                message += "\n\n"
                                messages.append({'text': message})
                        if 'third_party_reputations' in results:
                            if 'statistics' in results['third_party_reputations']:
                                message = f"| **ReversingLabs Third Party Results** | **Query**: `{_cell(query)}` |\n"
                                message += '| :- | :- |\n'
                                malicious = results['third_party_reputations']['statistics']['malicious']
                                suspicious = results['third_party_reputations']['statistics']['suspicious']
                                clean = results['third_party_reputations']['statistics']['clean']
                                undetected = results['third_party_reputations']['statistics']['undetected']
                                total = results['third_party_reputations']['statistics']['total']
                                message += f"| **Statistics** | Total: `{_cell(total)}` |\n"
                                message += f"| Undetected | `{_cell(undetected)}` |\n"
                                message += f"| Clean | `{_cell(clean)}` |\n"
                                message += f"| Suspicious | `{_cell(suspicious)}` |\n"
                                message += f"| Malicious | `{_cell(malicious)}` |\n"
                                message += "\n\n"
                                messages.append({'text': message})
                        if 'modified_time' in results:
                            messages.append({'text': f"**Last updated:** `{_cell(results['modified_time'])}`\n"})
            if querytype == 'hash':
                ticloudfields = collections.OrderedDict({
                    'classification': 'Classification',
                    'first_seen': 'Timestamp',
                    'classification_result': 'Name',
                })
                ticorehashfields = collections.OrderedDict({
                    'md5': 'MD5',
                    'rha0': 'RHA0',
                    'sha1': 'SHA1',
                    'sha256': 'SHA256',
                    'sha512': 'SHA512',
                    'ssdeep': 'SSDEEP',
                    'tlsh': 'TLSH',
                })
                data = {
                    'hash_values': [f"{query}",],
                    'include_networkthreatintelligence': True,
                    'skip_reanalysis': True,
                }
                with requests.post(url=a1kendpoint, headers=a1kheaders, json=data, timeout=(10, 30)) as response:
                    results = response.json()
                    if 'count' in results:
                        if results['count']>0:
                            samplehashes = []
                            uploads = []
                            results = results['results']
                            for result in results:
                                message = f"| **ReversingLabs A1000 Spectra Analyze** | **Query**: `{_cell(query)}` |\n"
                                message += '| :- | :- |\n'
                                if 'ticloud' in result:
                                    for ticloudfield in ticloudfields:
                                        if ticloudfield in result['ticloud']:
                                            value = result['ticloud'][ticloudfield]
                                            if ticloudfield == 'classification':
                                                value += f" ({result['ticloud']['riskscore']})"
                                        message += f"| {ticloudfields[ticloudfield]} | `{_cell(value)}` |\n"
                                if 'ticore' in result:
                                    if 'info' in result['ticore']:
                                        if 'file' in result['ticore']['info']:
                                            if 'size' in result['ticore']['info']['file']:
                                                message += f"| **Filesize** | `{_cell(result['ticore']['info']['file']['size'])}` |\n"
                                                if 'hashes' in result['ticore']['info']['file']:
                                                    for hashset in result['ticore']['info']['file']['hashes']:
                                                        if 'name' in hashset:
                                                            if hashset['name'] in ticorehashfields:
                                                                name = ticorehashfields[hashset['name']]
                                                                value = hashset['value']
                                                                if name.lower() in ('sha256',):
                                                                    samplehashes.append(value)
                                                                message += f"| {name} | `{_cell(value)}` |\n"
                                message += '\n\n'
                                messages.append({'text': message})
                                if samplehashes:
                                    def _download_sample(samplehash):
                                        try:
                                            a1kendpoint = f"https://a1000.reversinglabs.com/api/samples/{samplehash}/download/"
                                            with requests.get(url=a1kendpoint, headers=a1kheaders, timeout=(10, 30)) as sample:
                                                return samplehash, sample.content
                                        except Exception:
                                            return samplehash, None

                                    pool = ThreadPoolExecutor(max_workers=min(len(samplehashes), 6))
                                    try:
                                        futures = [pool.submit(_download_sample, h) for h in samplehashes]
                                        done, _not_done = concurrent.futures.wait(futures, timeout=25)
                                        for fut in done:
                                            samplehash, content = fut.result()
                                            if content is not None:
                                                uploads.append({'filename': f"sample-{samplehash}.bin", 'bytes': content})
                                    finally:
                                        pool.shutdown(wait=False, cancel_futures=True)
                            uploads.append({'filename': 'reversingslabs-'+query+'-'+datetime.datetime.now().strftime('%Y%m%dT%H%M%S')+'.json', 'bytes': response.content})
                            messages.append({'text': 'ReversingLabs JSON output and related samples:', 'uploads': uploads})
                if checkMD5(query):
                    ticendpoint += f'/md5/{query}'
                if checkSHA1(query):
                    ticendpoint += f'/sha1/{query}'
                if checkSHA256(query):
                    ticendpoint += f'/sha256/{query}'                    
                ticendpoint += '?format=json&extended=True'
                with requests.get(url=ticendpoint, headers=ticheaders, auth=(settings.APIURL['ticloud']['username'],settings.APIURL['ticloud']['password']), timeout=(10, 30)) as response:
                    if response.status_code in (200,):
                        json_response = response.json()
                        if 'rl' in json_response:
                            rl = json_response['rl']
                            if 'malware_presence' in rl:
                                results = rl['malware_presence']
                                ticfields = collections.OrderedDict({
                                    'status': 'Classification',
                                    'reason': 'Reason',
                                    'threat_name': 'Name',
                                    'threat_level': 'Threat Level',
                                    'trust_factor': 'Reliability',
                                    'first_seen': 'First Seen',
                                    'last_seen': 'Last Seen',
                                    'scanner_percent': 'Detection Rate',
                                })
                                threat_levels = {
                                    '1': 'Not urgent',
                                    '2': 'Warrants investigation',
                                    '3': 'Warrants investigation',
                                    '4': 'Immediate response required',
                                    '5': 'Immediate response required',
                                }
                                trust_levels = {
                                    '0': 'Confirmed by other sources',
                                    '1': 'Usually reliable',
                                    '2': 'Fairly reliable',
                                    '3': 'Doubtful',
                                    '4': 'Reserved',
                                    '5': 'Cannot be judged',
                                }
                                message = f"| **ReversingLabs TitaniumCloud** | **Query**: `{_cell(query)}` |\n"
                                message += "| :- | :- |\n"
                                for ticfield in ticfields:
                                    if ticfield in results:
                                        value = results[ticfield]
                                        if ticfield == 'threat_level':
                                            if str(value) in threat_levels:
                                                value = threat_levels[str(value)]
                                            else:
                                                value = 'Unknown'
                                        if ticfield == 'trust_factor':
                                            if str(value) in trust_levels:
                                                value = trust_levels[str(value)]
                                            else:
                                                value = 'Unknown'
                                        if ticfield == 'scanner_percent':
                                            value = str(round(value,2))+'%'
                                        message += f"| {ticfields[ticfield]} | `{_cell(value)}` |\n"
                                message += "\n\n"
                                messages.append({'text': message})
        else:
            messages.append({'text': f"ReversingLabs module does not understand type/query: {query}"})
    except Exception:
        log.exception("reversinglabs module error")
        messages.append({'text': 'The ReversingLabs lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
