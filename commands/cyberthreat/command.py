#!/usr/bin/env python3
import logging
from commands import cmdutils
import re
import tldextract
from datetime import datetime

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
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

from . import cyberthreat

_actorlist = None


def _actors():
    """The actors cyberthreat.nl knows, by name. Fetched on first use, not on import.

    A request at import time meant that an API that was down, or a key that was
    not set yet, kept the whole module from loading until the bot was restarted.
    A failed fetch is not remembered, so the next command tries again; the
    indicator lookups work without the list.
    """
    global _actorlist
    if _actorlist is None:
        try:
            results = cyberthreat.wget('actors')
            _actorlist = {actor['name']: actor for actor in results['results']}
        except Exception:
            return {}
    return _actorlist


log = logging.getLogger('MatterBot')


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


@cmdutils.ai_accepts(cmdutils.IP, cmdutils.DOMAIN, cmdutils.URL)
@cmdutils.aitool
def process(command, channel, username, params, files, conn):
    # The placeholder from defaults.py is not a key: say so and send nothing.
    key = settings.APIURL['cyberthreat'].get('apikey')
    if not key or str(key).startswith('<'):
        return {'messages': [{'text': 'cyberthreat.nl is not configured. Set `apikey` in `settings.py` (https://cyberthreat.nl/).'}]}
    filters = '&'.join(settings.APIURL['cyberthreat']['filters'])


    if len(params)>0:
        params = params[0].replace('[', '').replace(']', '').replace('hxxp','http').lower()
        intro = f"cyberthreat.nl *Hosting Intelligence* API search for `{params}`:"
        listitem = '`\n- `'
        try:

            actorlist = _actors()
            if params in actorlist:
                text = f"**{actorlist[params]['name'].capitalize()}**\n`{_cell(actorlist[params]['description'])}`"

            elif re.search(r"^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\:[0-65535]*)?$", params):
                results = cyberthreat.wget('addresses/'+params+'?'+filters)
                for address in results:
                    last_seen = datetime.strptime(address['last_seen'], '%Y-%m-%dT%H:%M:%S.%f%z')
                    text=f"IPv4 address `{params}` {settings.confidence_tabel[address['credibility']]['level']} used by the actor **`{_cell(address['actor']).capitalize()}`**.\n"
                    text+=f"Last seen: {last_seen.strftime('%Y-%m-%d')}"
            elif params:
                extract = tldextract.extract(params)
                extracted_domain = extract.registered_domain
                if extracted_domain:
                    results = cyberthreat.wget('domains?domain='+extracted_domain+'&'+filters)
                    results = results.get('results')
                    fqdnlist = dict()
                    
                    """
                    resufle the list so we can work with it as we want.
                    """
                    for result in results:
                        domain = result['domain']
                        fqdn   = result['fqdn']
                        if domain not in fqdnlist:
                            fqdnlist[domain]={'subdomains': set()}
                        if not fqdn==domain:
                            fqdnlist[domain]['subdomains'].add(fqdn)
                        last_seen = datetime.strptime(result['last_seen'], '%Y-%m-%dT%H:%M:%S.%f%z')
                        fqdnlist[domain]['credibility']=min(fqdnlist[domain].get('credibility',10), result['credibility'])
                        fqdnlist[domain]['last_seen']=max(fqdnlist[domain].get('last_seen', last_seen), last_seen)
                        fqdnlist[domain]['actor'] = result.get('actor')
                        fqdnlist[domain]['type']  = result.get('type')
                    
                    if len(fqdnlist):
                        text='The domainname '

                        """
                        There should have been only one domain returned, but for robustness we do a for loop.
                        """
                        for domain in fqdnlist:
                            text+=f"`{_cell(domain)}` {settings.confidence_tabel[fqdnlist[domain]['credibility']]['level']} hosted on the `{_cell(fqdnlist[domain]['type'])}` network of actor **`{_cell(fqdnlist[domain]['actor']).capitalize()}`**.\n"
                            text+=f"Last seen: {fqdnlist[domain]['last_seen'].strftime('%Y-%m-%d')}.\n"
                            if len(fqdnlist[domain]['subdomains']):
                                text+=f"We have found the following subdomains: \n- `{listitem.join(_cell(fqdn) for fqdn in sorted(fqdnlist[domain]['subdomains']))}`."
                else:
                    """ In case the params doesnt even look like a valid domain name. """
                    return

            if 'text' in locals():
                return {'messages': [
                    {'text': intro + '\n' + text},
                ]}
            #else:
            #    return {'messages': [
            #        {'text': 'cyberthreat API searched for `%s` without result' % (params.strip(),)}
            #    ]}
        except Exception:
            log.exception("cyberthreat module error")
            return {'messages': [
                {'text': 'The cyberthreat.nl lookup failed; see the bot log for details.'},
            ]}
