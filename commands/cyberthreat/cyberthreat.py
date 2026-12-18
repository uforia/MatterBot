#!/usr/bin/env python3
import os
import requests
import logging

"""
Util section
"""

def getapikey(*args, **kwargs) -> str :
    try:
        return os.environ.get('CYBERTHREAT_APIKEY', settings.APIURL['cyberthreat']['apikey'])
    except:
        raise Exception("Could not get token. API key should be supplied in the variable CYBERTHREAT_APIKEY or in settings.py")


def wget(url: str) -> dict:
    """
    wget is a default way to get information from the cyberthreat API. Provide a full path to an API endpoint, starting with a /.
    Returns json.
    """

    if url.startswith(('http://', 'https://')):
        pass
    elif url.startswith(('api/v2', '/api/v2')):
        raise ValueError('api path should be in the settings file and not duplicated here.')
    else:
        url = settings.APIURL['cyberthreat']['url']+url

    try:
        headers =  {"Content-Type":"application/json",
                    "Accept": "application/json",
                    "Authorization": f'Token {getapikey()}'}

        logging.debug(f"GET: {url}")
        response = requests.get(url, headers=headers, timeout=(10, 30))
        if response.status_code >= 500:
            # Asked once more, at once: a wait here held up the reply in the channel,
            # and twice per command (the actor list, then the lookup).
            logging.info("Error %s. Asking once more.", response.status_code)
            response = requests.get(url, headers=headers, timeout=(10, 30))

    except requests.exceptions.Timeout:
        raise Exception('Timeout')
    except requests.exceptions.TooManyRedirects:
        raise Exception('Too many redirects!')

    except requests.exceptions.RequestException as e:
        # catastrophic error. bail.
        raise Exception(f'Connection error!\n{e}')

    else:
        if response.status_code == 200:
            return response.json()
        else:
            raise Exception(f'Response code {response.status_code}\n{response.text}')


from commands import cmdutils  # noqa: E402

settings = cmdutils.load_settings(__package__, __file__)
