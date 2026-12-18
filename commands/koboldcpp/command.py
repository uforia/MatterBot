#!/usr/bin/env python3

import json
import random
import re
import requests

from commands import cmdutils
from matterbot_formatting import sanitize_inline, sanitize_prose

settings = cmdutils.load_settings(__package__, __file__)


def _answer(prompt, num, text):
    """One answer as it is posted: the prompt in its code span, the model's text in a quote.

    The model's text mentions no one and links nowhere (sanitize_prose(), #430): a
    prompt can lead it to write anything. Every line of it is quoted, so the quote
    holds the text as sanitize_prose() read it, a code block whole.
    """
    quoted = sanitize_prose(text).replace('\n', '\n> ')
    return f'**KoboldCPP LLM** Prompt: `{sanitize_inline(prompt)}` - Answer {num:d}:\n> {quoted}\n'


def process(command, channel, username, params, files, conn):
    if len(params)>0:
        params = ' '.join(params)
        stripchars = r'`\n\r\'\"'
        regex = re.compile(stripchars)
        params = json.dumps(regex.sub(' ', params, re.IGNORECASE))
        headers = {
            "Content-Type": settings.CONTENTTYPE,
            "Authorization": "Bearer %s" % settings.APIURL['koboldcpp']['key'],
        }
        randkey = random.randint(0,9999)
        data = {
            "n": 1,
            "prompt": f"\n### Instruction:\n{params}\n### Response:\n",
            "stop_sequence": ["### Instruction:", "### Response:"],
            "temperature": settings.TEMP,
            "max_context_length": settings.CL,
            "max_length": settings.L,
            "rep_pen": 1.07,
            "rep_pen_range": 360,
            "rep_pen_slope": 0.7,
            "tfs": 1,
            "top_a": 0,
            "top_k": 100,
            "top_p": 0.92,
            "typical": 1,
            "sampler_order": [6, 0, 1, 3, 4, 2, 5],
            "memory": "",
            "trim_stop": True,
            "min_p": 0,
            "dynatemp_range": 0,
            "dynatemp_exponent": 1,
            "smoothing_factor": 0,
            "banned_tokens": [],
            "render_special": False,
            "logprobs": False,
            "presence_penalty": 0,
            "logit_bias": {},
            "use_default_badwordsids": False,
            "bypass_eos": False,
            "quiet": True,
            "genkey": "KCPP{:03d}".format(randkey)
        }
        with requests.post(settings.APIURL['koboldcpp']['url'], json=json.dumps(data), headers=headers, timeout=(10, 30)) as response:
            answers = response.json()
            if 'results' in answers:
                num = 1
                messages = []
                for answer in answers['results']:
                    messages.append({'text': _answer(params, num, answer['text'])})
            if len(messages):
                return {'messages': messages}
    else:
        return {'messages': [
            {'text': 'At least ask me something, %s!' % (username,)},
        ]}
