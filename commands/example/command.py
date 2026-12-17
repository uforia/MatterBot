#!/usr/bin/env python3
#
# GENERAL INFORMATION
#
# This is an example module that responds to various forms of 'hello'. It describes the basics
# needed to create your own Mattermost channel binds and handlers.
#
# BASIC SETUP
#
# 1) Every module must set a list() of binds to configure what commands to listen for.
# 2) Every module must set a list() of channels to configure what channels to listen in.
# 3) Every module must implement the process(connection, channel, username, params) function.
#    This process() function is called by the main worker thread and returns a dict that tells
#    the main worker thread what to do, such as sending messages to the channel/user.
# 4) Make sure to modify the 'pathlib' construct below to reflect the correct (directory)
#    name for your module: 'commands.<modulename>' and 'commands/<modulename>/settings.py'
#    should be set correctly. This is used for dynamically loading defaults and overwriting
#    them with your own configuration in the 'settings.py' file.
# 5) The module returns a dictionary with the data it found, and MatterBot renders it
#    (as a card, or as a table). Everything that is not your own text - an API's answer,
#    a username, the query - goes in a field 'value', and nowhere else: text from outside
#    can then not post Markdown of its own in the channel.
#
#    {'source': 'Example',                          # shown as the first line
#     'responses': [{
#        'preamble': 'Markdown you wrote yourself',  # optional
#        'records': [{'fields': [
#           {'name': 'Field', 'value': 'text from the API'},
#        ]}],
#     }],
#     'uploads': [{'filename': 'XXX', 'bytes': b'ZZZ'}],   # optional
#    }
#
#    docs/MODULES.md explains how to write a module this way and how to test it,
#    docs/structured-output.md has the whole shape.
#
# 6) An error or usage reply can be a plain message, with a 'messages' key instead:
#
#    {'messages': [{'text': 'Usage: hello'}]}
#
#    To post nothing, return {'messages': []}.
#
# VARIABLES
#
# 1) BINDS: Python list(): which channel messages to listen to. **MANDATORY**
# 2) CHANS: Python list(): which channel(s) to listen in. **MANDATORY**
# 3) HELP: Python dict(): provides context-sensitive help for your module. The bot will
#    traverse the dictionary and explain all commands. Use the 'DEFAULT' key to let the
#    bot provide a default answer to a generic !help request as well. **OPTIONAL**
#
#       Example: HELP = {
#                           'DEFAULT': {
#                               'args': None,
#                               'desc': 'The bot will reply to your greeting!',
#                           },
#                           '<subcommand>' {
#                               'args': '<value>',
#                               'desc': '<subcommand> does XYZ with <value>',
#                           }
#                       }
#
# Note: If you need custom settings for your module, put them in 'settings.py' so the
#       bot will overload the defaults through its import loader. This should be the
#       file for defining sensitive information such as API tokens, passwords,
#       internal URLs, etc. See the 'pathlib' config parser description/code below.
#
# PROCESS() FUNCTION PARAMETERS/MEANING
#
# 1) Command:    The command that triggered the module (e.g. '@ioc' or '!help')
# 2) Channel:    Channel name were the command was triggered
# 3) Username:   Username that triggered the command
# 4) Params:     Parameters to the command, as a Python list()
# 5) Files:      Attachments that were passed to the bot with the command
# 6) Conn:       The raw connection object to Mattermost. Check the mattermostdriver
#                documentation for more information. **WARNING**: It is dangerous to
#                directly communicate with the Mattermost server if you do not know
#                what you are doing, and you may experience unexpected crashes or
#                behaviour. Use this at your own risk!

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

def process(command, channel, username, params, files, conn):
    # It is highly recommended to use a custom User-Agent to
    # prevent certain APIs / WAFs from blocking you based on the
    # Python requests default header.
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for Example Module v1.0',
    }

    # Let's deal with the command now... In this example, we just say hi back to
    # the user! The greeting is our own text, so it is the 'preamble'. The username
    # is not, so it is a field 'value'.
    return {
        'source': 'Example',
        'responses': [{
            'preamble': 'It is nice to meet you!',
            'records': [{'fields': [
                {'name': 'User', 'value': username},
            ]}],
        }],
    }
