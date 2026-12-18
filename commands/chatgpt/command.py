#!/usr/bin/env python3

import requests

from matterbot_formatting import sanitize_block

from commands import cmdutils

settings = cmdutils.load_settings(__package__, __file__)

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def process(command, channel, username, params, files, conn):
    if len(params)>0:
        params = ' '.join(params)
        headers = {
            "Content-Type": settings.CONTENTTYPE,
            "Authorization": "Bearer %s" % (settings.APIKEY,),
        }
        data = {
            "model": settings.MODEL,
            "temperature": settings.TEMPERATURE,
            "max_tokens": settings.MAX_TOKENS,
            "prompt": params,
        }
        with requests.post(settings.APIENDPOINT, json=data, headers=headers, timeout=(10, 30)) as response:
            answer = response.json()
            reply = None
            if 'error' in answer:
                reply = "An error occurred querying OpenAI: `"+_cell(answer['error']['message'])+'`'
            if 'choices' in answer:
                # In the code block: no run of backticks in the answer may close it. The answer
                # starts on a line of its own: on the fence's line it is the block's language,
                # and a backtick there means no block at all.
                content = str(answer['choices'][0]['message']['content']).lstrip('\r\n')
                reply = '\n```\n%s\n```' % (sanitize_block(content),)
            if reply:
                return {'messages': [
                    {'text': reply},
                ]}
    else:
        return {'messages': [
            {'text': 'At least ask me something, %s!' % (username,)},
        ]}
