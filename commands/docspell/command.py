#!/usr/bin/env python3

import datetime
import re
import requests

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

def getToken():
    auth = {
        'account': settings.APIURL['docspell']['username'],
        'password': settings.APIURL['docspell']['password'],
        'rememberMe': True,
    }
    headers = {
        'Content-Type': settings.CONTENTTYPE,
        'Accept-Encoding': settings.CONTENTTYPE,
        'User-Agent': 'MatterBot integration for Docspell v0.1',
    }
    try:
        url = f"{settings.APIURL['docspell']['url']}/open/auth/login"
        with requests.post(url, headers=headers, json=auth, timeout=(10, 30)) as response:
            json_response = response.json()
            if 'token' in json_response and 'validMs' in json_response:
                return json_response['token']
            else:
                return None
    except:
        return None

def _cell(value):
    """A value from the API, safe in a code span in a table: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def _highlight(text):
    """A line of document text in code spans. Docspell marks each match with `**`: the
    matches stay in bold, around their own code span, so no text of the document is Markdown."""
    parts = [(i % 2, _cell(part).strip()) for i, part in enumerate(str(text).split('**'))]
    return ' '.join(('**`%s`**' if match else '`%s`') % part for match, part in parts if part)


def process(command, channel, username, params, files, conn):
    stripchars = r'\|\`\r\n\'\"'
    regex = re.compile('[%s]' % stripchars)
    if len(params)>0:
        try:
            messages = []
            querytypes = ('search', 'upload')
            if params[0] not in querytypes:
                querytype = 'search'
            else:
                querytype = params[0]
                params = params[1:]
            token = getToken()
            if token:
                if querytype in ('search',):
                    headers = {
                        'Content-Type': settings.CONTENTTYPE,
                        'Accept-Encoding': settings.CONTENTTYPE,
                        'User-Agent': 'MatterBot integration for Docspell v0.1',
                        'X-Docspell-Auth': f"{token}",
                        'searchMode': 'Normal',
                        'query': 'string',
                    }
                    reserved_str = r"""? & | ! { } [ ] ( ) ^ ~ * : \ " ' + -"""
                    esc_dict = { chr : f"\\{chr}" for chr in reserved_str}
                    res = [ ''.join(esc_dict.get(chr, chr) for chr in sub) for sub in params]
                    query = f"content%3A%22{' '.join(res)}%22"
                    url = f"{settings.APIURL['docspell']['url']}/sec/item/search?q={query}&withDetails=True"
                    with requests.get(url=url, headers=headers, timeout=(10, 30)) as response:
                        json_response = response.json()
                        if "groups" in json_response:
                            if "name" in json_response['groups'][0]:
                                if json_response['groups'][0]['name'] == 'Results':
                                    items = json_response['groups'][0]['items']
                                    if len(items):
                                        files = []
                                        count = 0
                                        message = f"**{settings.NAME} Search Results for**: {' '.join(params)}\n\n"
                                        message += "| Date             | Name | Pages | Highlights |\n"
                                        message += "| ---------------- | :- | -: | :- |\n"
                                        for item in sorted(items, key=lambda items: items['date'], reverse=True):
                                            name = item['name']
                                            msdate = item['date']
                                            date = datetime.datetime.fromtimestamp(msdate/1000.0).strftime('%Y/%m/%d')
                                            attachments = item['attachments']
                                            if len(attachments):
                                                attachment = attachments[0]
                                                id = attachment['id']
                                                if 'pageCount' in attachment:
                                                    pages = attachment['pageCount']
                                                else:
                                                    pages = '-'
                                                if id:
                                                    url = f"{settings.APIURL['docspell']['url']}/sec/attachment/{id}"
                                                    headers = {
                                                        'Accept-Encoding': 'application/octet-stream',
                                                        'User-Agent': 'MatterBot integration for Docspell v0.1',
                                                        'X-Docspell-Auth': f"{token}",
                                                    }
                                                    with requests.get(url=url, headers=headers, timeout=(10, 30)) as download:
                                                        entry = {'filename': name, 'bytes': download.content}
                                                        if entry not in files:
                                                            files.append(entry)
                                            else:
                                                attachments = '-'
                                            highlights = item['highlighting']
                                            if len(highlights):
                                                lines = []
                                                for highlight in highlights:
                                                    for line in highlight['lines']:
                                                        subline = regex.sub(' ', line)
                                                        keywords = regex.sub('',' '.join(params))
                                                        subline = re.findall(r'.{0,'+str(settings.PREAMBLE)+'}'+re.escape(keywords)+'.{0,'+str(settings.POSTAMBLE)+'}', subline, re.IGNORECASE)
                                                        if len(subline):
                                                            lines.append(_highlight('... '+subline[0]+' ...'))
                                                        else:
                                                            try:
                                                                subline = regex.sub(' ', line)
                                                                keywords = keywords.split(' AND ')[0]
                                                                keywords = keywords.split(' OR ')[0]
                                                                keywords = keywords.split(' && ')[0]
                                                                keywords = keywords.split(' || ')[0]
                                                                subline = re.findall(r'.{0,'+str(settings.PREAMBLE)+'}'+re.escape(keywords)+'.{0,'+str(settings.POSTAMBLE)+'}', subline, re.IGNORECASE)
                                                                if len(subline):
                                                                    lines.append(_highlight('... '+subline[0]+' ...'))
                                                                else:
                                                                    lines.append('*Search terms too far apart to show in highlight*')
                                                            except:
                                                                lines = ['*N/A*',]
                                            else:
                                                lines = ['*N/A*',]
                                            highlights = ' --- '.join(lines)
                                            message += f"| {date} | `{_cell(name)}` | `{_cell(pages)}` | {highlights} |\n"
                                            count += 1
                                            if count>9:
                                                message += '\n\n'
                                                message += f"*Returning the first **10** of **{len(items)}** results only; refine your search if needed!*\n"
                                                break
                                        if count>0:
                                            messages.append({'text': message})
                                            if len(files)>0:
                                                messages.append({'text': 'Related Downloads:', 'uploads': files})
                                    else:
                                        messages.append({'text': f"No results found for {' '.join(params)}"})
                if querytype in ('upload',):
                    if not len(files):
                        messages.append({'text': "You need to include at least one (1) attachment to be uploaded to the collective."})
                    else:
                        collective = settings.APIURL['docspell']['username'].split('/')[0]
                        if not collective:
                            messages.append({'text': "There are problems with the credentials configuration, please resolve these first and then try again."})
                        else:
                            url = f"{settings.APIURL['docspell']['url']}/sec/upload/item"
                            headers = {
                                'X-Docspell-Auth': f"{token}",
                            }
                            entries = []
                            for file in files:
                                filename = file['name']
                                id = file['id']
                                content = conn.files.get_file(id).content
                                mime_type = file['mime_type']
                                filesize = file['size']
                                contentfields = {'file': (filename, content, mime_type)}
                                with requests.post(url=url, headers=headers, files=contentfields, timeout=(10, 30)) as response:
                                    if response.status_code in (200, 201):
                                        entries.append({
                                            'success': True,
                                            'filename': filename,
                                            'size': filesize,
                                            'mime': mime_type,
                                        })
                                    else:
                                        entries.append({
                                            'success': False,
                                            'filename': filename,
                                            'size': filesize,
                                            'mime': mime_type,
                                        })
                            if len(entries):
                                message = '**Docspell Uploads**:\n\n'
                                message += '| Status | Name | Size | MIME |\n'
                                message += '| :- | :- | -: | :- |\n'
                                for entry in entries:
                                    success = ':white_check_mark:' if entry['success'] else ':x:'
                                    message += f"| {success} | `{entry['filename']}` | `{entry['size']}` | `{entry['mime']}` |\n"
                                message += '\n\n'
                            messages.append({'text': message})
            else:
                messages.append({'text': "An error occurred acquiring a Docspell auth token. Check your settings and try again."})
        except Exception:
            log.exception("docspell module error")
            messages.append({'text': 'The Docspell request failed; see the bot log for details.'})
        finally:
            return {'messages': messages}
