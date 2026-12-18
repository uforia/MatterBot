#!/usr/bin/env python3

from argostranslate import package, translate
import requests
from matterbot_formatting import sanitize_inline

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

def process(command, channel, username, params, files, conn):

    if not params:
        return {'messages': [{'text': "No parameters provided."}]}

    try:
        messages = []
        allowedFrom = []
        allowedTo = []

        def translationTable():
            try:
                url = settings.PACKAGES

                # Request data from the API
                response = requests.get(url, timeout=(10, 30))
                response.raise_for_status()

                json_response = response.json()

                # Create a markdown table for every available language pack in the index from or to the DEFAULT_LAN               
                table = "| " + "Source language " +  "| Destination language " + "| From code " +  "| To code " + "|\n"
                table += "| " + " | ".join(["---"] * 4) + " |\n"
                
                for language in json_response:
                    fromLanCode = language['from_code']
                    fromLanName = language['from_name']
                    toLanCode = language['to_code']
                    toLanName = language['to_name']

                    if fromLanCode or toLanCode == settings.DEFAULT_LAN:
                        table += "| " + f"{fromLanName} " +  f"| {toLanName} " + f"| {fromLanCode} " +  f"| {toLanCode} " + "|\n"
                        if fromLanCode not in allowedFrom:
                            allowedFrom.append(fromLanCode)
                        elif toLanCode not in allowedTo:
                            allowedTo.append(toLanCode)
                    
            except requests.exceptions.RequestException:
                # Handle HTTP request errors
                log.exception("argostrans module error")
                messages.append({'text': 'The Argos Translate lookup failed; see the bot log for details.'})
            return table, allowedFrom, allowedTo
        
        allowedFrom = translationTable()[1]
        allowedTo = translationTable()[2]

        sourceLan = params[0]
        if not sourceLan or len(sourceLan) != 2 or sourceLan not in allowedFrom:
            if sourceLan != '-h':
                messages.append({'text': f"`{sourceLan}` is not a valid source language code, choose from:"})
            return messages.append({'text': translationTable()[0]})

        prefLan = params[1]
        content = params[2:]

        def translateString(content, sourceLan, prefLan, destLan=settings.DEFAULT_LAN):
            if len(prefLan) != 2 or prefLan not in allowedFrom:
                if len(prefLan) == 2:
                    messages.append({'text': f"`{prefLan}` is not a valid language code, choose from:"})
                    return messages.append({'text': translationTable()[0]})
                prefLan = destLan
                content = params[1:]
            else:
                destLan = prefLan
            content = ' '.join(content[0:])

            # Check for new language packages to install
            installed_packages = package.get_installed_packages()
            package.update_package_index()
            updateIndex = package.get_available_packages()

            try:
                # Filter for correct language packages
                packageSelection = next(filter(lambda x: x.from_code == sourceLan and x.to_code == destLan, updateIndex))
                if packageSelection not in installed_packages:
                    package.install_from_path(packageSelection.download())
            except:
                messages.append({'text': f"{sourceLan} → {destLan} is not a valid translation pair."})
                return messages.append({'text': translationTable()[0]})
                    
            translation = translate.translate(content, sourceLan, destLan)
            # The model's text goes in a code span: no backtick or line break in it may end the span.
            return messages.append({'text': f"**Argos Translation Results**:\n`{sanitize_inline(translation)}`"})
        
        translateString(content, sourceLan, prefLan)

    except Exception:
        # Catch other unexpected errors
        log.exception("argostrans module error")
        messages.append({'text': 'The Argos Translate lookup failed; see the bot log for details.'})
    finally:
        return {'messages': messages}