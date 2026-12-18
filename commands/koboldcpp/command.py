#!/usr/bin/env python3

import json
import logging
import random
import re
import requests

from commands import cmdutils
from matterbot_formatting import sanitize_inline, sanitize_prose

settings = cmdutils.load_settings(__package__, __file__)
log = logging.getLogger('MatterBot')

# Taken out of the prompt: a backtick, a line break, a quote (#532).
_STRIP = re.compile(r'[`\r\n\'"]')
_NOT_CONFIGURED = 'KoboldCPP is not configured. Set `url` and `key` under `koboldcpp` in `settings.py`.'


def _text(text):
    return {'messages': [{'text': text}]}


def _api():
    """The module's entry of APIURL: `koboldcpp`, or `llm`, as defaults.py named it before #532."""
    apiurl = getattr(settings, 'APIURL', None) or {}
    return apiurl.get('koboldcpp') or apiurl.get('llm') or {}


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
        api = _api()
        url = api.get('url')
        if not isinstance(url, str) or not url or url.startswith('<'):
            return _text(_NOT_CONFIGURED)
        params = json.dumps(_STRIP.sub(' ', ' '.join(params)))
        headers = {
            "Content-Type": settings.CONTENTTYPE,
            "Authorization": "Bearer %s" % (api.get('key') or ''),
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
        try:
            with requests.post(url, json=json.dumps(data), headers=headers, timeout=(10, 30)) as response:
                if response.status_code != 200:
                    return _text(f'KoboldCPP returned HTTP {int(response.status_code)}.')
                answers = response.json()
        except requests.RequestException:
            log.exception('koboldcpp request failed')
            return _text('The KoboldCPP request failed; see the bot log for details.')
        except ValueError:
            log.exception('koboldcpp returned non-JSON')
            return _text('KoboldCPP returned a non-JSON response.')
        results = answers.get('results') if isinstance(answers, dict) else None
        texts = [result['text'] for result in (results if isinstance(results, list) else [])
                 if isinstance(result, dict) and isinstance(result.get('text'), str)]
        if not texts:
            return _text('KoboldCPP returned no answer.')
        return {'messages': [{'text': _answer(params, num, text)} for num, text in enumerate(texts, 1)]}
    else:
        return {'messages': [
            {'text': 'At least ask me something, %s!' % (username,)},
        ]}
