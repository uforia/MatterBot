#!/usr/bin/env python3

import hashlib

import logging
from commands import cmdutils

log = logging.getLogger('MatterBot')

settings = cmdutils.load_settings(__package__, __file__)

def _cell(value):
    """A value, safe in a code span in a table cell: no backtick, pipe or line break."""
    return str(value).replace('`', '').replace('|', '/').replace('\n', ' ').replace('\r', '')


def process(command, channel, username, params, files, conn):
    params = ' '.join(params)
    messages = []
    filefields = {
        'name': 'Filename',
        'size': 'Size',
        'mime_type': 'MIME-type',
        'sha256': 'SHA256',
    }
    hashfields = ['sha256']
    if not files:
        # Everything below works on the attached files; without one there is nothing to analyze.
        return {'messages': [{'text': 'Attach one or more files to analyze.'}]}
    try:
        if len(files):
            autoexecs = set()
            header = '**Analysis for `%s` file(s)**\n\n' % (len(files),)
            for filefield in filefields:
                header += '| %s ' % (filefields[filefield],)
            header += '|\n'
            for filefield in filefields:
                if filefield in ('size',):
                    header += '| -: '
                else:
                    header += '| :- '
            header += '|\n'
            message = header
            for file in files:
                id = file['id']
                for filefield in filefields:
                    if filefield in file:
                        message += '| `%s` ' % (_cell(file[filefield]),)
                    if filefield in hashfields:
                        sha256 = hashlib.sha256(conn.files.get_file(id).content).hexdigest()
                        message += '| `%s` ' % (sha256,)
                        autoexecs.add(sha256)
                message += '|\n'
        message += '\n\n'
        messages.append({'text': message})
        for autoexec in autoexecs:
            for command in settings.AUTOEXEC:
                messages.append({'text': '%s %s' % (command, autoexec)})
    except Exception:
        log.exception("analyze module error")
        messages.append({'text': 'The analysis failed; see the bot log for details.'})
    finally:
        return {'messages': messages}
