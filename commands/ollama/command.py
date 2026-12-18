#!/usr/bin/env python3

import re
import requests

import logging
from commands import cmdutils

log = logging.getLogger('MatterBot')

settings = cmdutils.load_settings(__package__, __file__)

def process(command, channel, username, params, files, conn):
    messages = []
    try:
        stripchars = r'`\n\r\'\"'
        regex = re.compile(stripchars)
        if len(params)>0:
            params = regex.sub('. ', ' '.join(params), re.IGNORECASE)
            headers = {
                "Content-Type": settings.CONTENTTYPE,
            }
            if settings.APIKEY:
                headers['Authorization'] = f"Bearer {settings.APIKEY}"
            data = {
                "model": settings.MODEL,
                "stream": False,
                "prompt": params,
                "keep_alive": -1,
                "options": {
                    "temperature": settings.TEMPERATURE,
                }
            }
            messages = []
            with requests.post(settings.APIENDPOINT, json=data, headers=headers, timeout=(10, 30)) as response:
                answer = response.json()
                reply = None
                if 'response' in answer:
                    message = f'**AI LLM** Prompt: `{params}` - Answer:\n'
                    message += ">"+answer['response']
                    message += '\n'
                    messages.append({'text': message})
                else:
                    messages.append({'text': 'No answer was given by the AI LLM.'})
        else:
            messages.append({'text': f"At least ask me something, {username}!"})
    except Exception:
        log.exception("ollama module error")
        messages.append({'text': 'An error occurred querying the AI LLM: `%s`:' % (params)},)
    finally:
        return {'messages': messages}
