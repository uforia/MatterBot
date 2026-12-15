#!/usr/bin/env python3

import re
import requests

### Dynamic configuration loader (do not change/edit)
from importlib import import_module
from types import SimpleNamespace
from pathlib import Path
import logging

log = logging.getLogger('MatterBot')


def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _value(value):
    """A count or a yes/no as it is; any other value from HIBP in a code span."""
    if isinstance(value, (bool, int)):
        return str(value)
    return f"`{_cell(value)}`" if value not in (None, '') else ''


def _link(url):
    """The logo's address as it is (the client links it) only when it is a plain web address."""
    return url if re.fullmatch(r'https?://[^\s()\[\]<>`|]+', str(url)) else _value(url)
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

def process(command, channel, username, params, files, conn):

    if not params:
        return {'messages': [{'text': "No parameters provided. Type !help @hibp to see what to do"}]}

    if len(params) < 2:
        return {'messages': [{'text': "A search type and a value are needed. Type !help @hibp to see what to do"}]}

    param_searchtype = params[0]
    param_searchvalue = params[1]

    api_url_map = {
        "email": settings.APIURL['hibp_email']['url'],
        "domain": settings.APIURL['hibp_domain']['url'],
        "breach": settings.APIURL['hibp_breach']['url'],
    }

    # Check if param_searchtype is valid
    if param_searchtype not in api_url_map:
        return {'messages': [{'text': "No type selected or invalid type. Type !help @hibp to see what to do"}]}

    # Construct API URL
    api_url = f"{api_url_map[param_searchtype]}{param_searchvalue}"

    headers = {
        'Accept-Encoding': settings.CONTENTTYPE,
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for HaveIBeenPwned v0.1',
        'hibp-api-key': settings.APIURL['hibp']['key'],
    }

    try:
        messages = []

        # Request data from the API
        response = requests.get(api_url, headers=headers, timeout=(10, 30), allow_redirects=False)

        response.raise_for_status()  # Ensure we raise an error for bad status codes

        json_response = response.json()

        # Parse and process the data
        unique_common_names = set()

        message = ""

        if param_searchtype == "email" or param_searchtype == "domain" :

            message += "| Breach Name         |\n"
            message += "|---------------------|\n"

            for entry in json_response:

                if param_searchtype == "email":

                    breach_name = entry.get('Name', 'Unknown Breach Name')

                    # Append formatted information to the message
                    message += f"| {_value(breach_name)}         |\n"

                elif param_searchtype == "domain":

                   #TODO
                    message += "COMING SOON"


        elif param_searchtype == "breach":

            # Extract information from the JSON
            # Extract information from the JSON
            breach_name = json_response.get('Name', 'Unknown Breach Name')
            breach_title = json_response.get('Title', 'Unknown Title')
            breach_domain = json_response.get('Domain', 'Unknown Domain')
            breach_date = json_response.get('BreachDate', 'Unknown Date')
            added_date = json_response.get('AddedDate', 'Unknown Added Date')
            modified_date = json_response.get('ModifiedDate', 'Unknown Modified Date')
            breach_pwn_count = json_response.get('PwnCount', 0)
            breach_description = json_response.get('Description', 'No description available.')
            breach_logo = json_response.get('LogoPath', '')
            breach_data_classes = ', '.join(map(str, json_response.get('DataClasses', [])))

            # Extract boolean values
            is_verified = json_response.get('IsVerified', False)
            is_fabricated = json_response.get('IsFabricated', False)
            is_sensitive = json_response.get('IsSensitive', False)
            is_retired = json_response.get('IsRetired', False)
            is_spam_list = json_response.get('IsSpamList', False)
            is_malware = json_response.get('IsMalware', False)
            is_subscription_free = json_response.get('IsSubscriptionFree', False)

            # Create the Markdown formatted table
            message += (
                "| Attribute                | Value                                   |\n"
                "|--------------------------|-----------------------------------------|\n"
                f"| Breach Name              | {_value(breach_name)}                          |\n"
                f"| Title                    | {_value(breach_title)}                         |\n"
                f"| Domain                   | {_value(breach_domain)}                        |\n"
                f"| Breach Date              | {_value(breach_date)}                          |\n"
                f"| Added Date               | {_value(added_date)}                           |\n"
                f"| Modified Date            | {_value(modified_date)}                        |\n"
                f"| Total Accounts Compromised| {_value(breach_pwn_count)}                     |\n"
                f"| Description              | {_value(breach_description)}                   |\n"
                f"| Logo                     | {_link(breach_logo)}                          |\n"
                f"| Data Classes             | {_value(breach_data_classes)}                  |\n"
                f"| Is Verified              | {_value(is_verified)}                          |\n"
                f"| Is Fabricated            | {_value(is_fabricated)}                        |\n"
                f"| Is Sensitive             | {_value(is_sensitive)}                         |\n"
                f"| Is Retired               | {_value(is_retired)}                           |\n"
                f"| Is on Spam List          | {_value(is_spam_list)}                         |\n"
                f"| Is Malware               | {_value(is_malware)}                           |\n"
                f"| Is Subscription Free     | {_value(is_subscription_free)}                |"
            )

        if message:
            messages.append({'text': message.strip()})
        else:
            messages.append({'text': f"No breach data found for `{param_searchvalue}`."})

    except requests.exceptions.RequestException:
        # Handle HTTP request errors
        log.exception("haveibeenpwned module error")
        messages.append({'text': 'The HIBP lookup failed; see the bot log for details.'})
    except Exception:
        # Catch other unexpected errors
        log.exception("haveibeenpwned module error")
        messages.append({'text': 'The HIBP lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
