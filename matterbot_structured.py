"""Structured command output: a module returns data, this renders the message.

A command module may return, instead of ``{'messages': [{'text': ...}]}``:

    {
        'source': 'NetAPI compromised check',
        'responses': [
            {
                'paragraph': 'optional section heading',
                'preamble': 'optional Markdown, written by the module',
                'records': [
                    {'fields': [
                        {'name': 'Matched', 'value': 'example.com', 'stixtype': 'domain-name'},
                        {'name': 'Reason', 'value': 'phishing', 'group': 'Verdict'},  # 'group': optional
                    ]},
                ],
                'render': 'kv',          # optional: 'table', 'list' or 'kv'
                'raw_markdown': '...',   # optional: Markdown the records cannot express
            },
        ],
        'uploads': [{'filename': 'report.pdf', 'bytes': b'...'}],   # optional; past 10, on posts of their own
    }

Who wrote a string decides how it is rendered:

- A field's ``value`` is DATA, usually an API's answer. Whatever it is, its
  str() is rendered inside a code span and cannot leave it: no mention, no link, no extra table cell, no
  extra line. ``stixtype`` adds defanging for ipv4-addr, ipv6-addr, domain-name
  and url; any other type, or none, changes nothing.
- ``source``, ``paragraph``, ``preamble``, ``raw_markdown``, a field's ``name``
  and ``group``, and the value of a field typed ``x-mb:markdown`` are MARKDOWN the module
  wrote. They are rendered as they are. Text from an API must not go there
  unless the module has validated it; tests/test_command_output_safety.py (R1)
  checks that per module.

to_legacy() is the one entry point: matterbot_core.CommandRunner calls it on
every result, so the channel, the AI analyst and the MCP server all receive the
legacy shape and need no knowledge of this one. Stdlib and matterbot_formatting
only, so the safety harness can load it from a trusted checkout.
"""

import re

from matterbot_formatting import defang_ioc

RENDERS = ('table', 'list', 'kv')
MARKDOWN = 'x-mb:markdown'
# A section's 'tone' is the colour of its card's left border.
TONES = {'danger': '#D24B4E', 'warning': '#E8A317', 'good': '#3DB887'}
# A card shows two fields side by side when both values are at most this long.
SHORT_VALUE = 28


class MalformedResponse(ValueError):
    """A module returned a structured result that cannot be rendered."""


def is_structured(result):
    return isinstance(result, dict) and 'responses' in result


def to_legacy(result):
    """A structured result as ``{'messages': [...]}``; anything else unchanged."""
    if not is_structured(result):
        return result
    errors = validate_structured(result)
    if errors:
        raise MalformedResponse('malformed structured response: ' + '; '.join(errors[:3]))
    return render_structured(result)


# --- Validation ---------------------------------------------------------------

def validate_structured(result):
    """Every shape error in a structured result, as a list of strings."""
    if not isinstance(result, dict):
        return ['response must be a dict']
    errors = []
    if 'messages' in result:
        errors.append("response has both 'messages' and 'responses'")
    if not isinstance(result.get('source'), str) or not result['source'].strip():
        errors.append("'source' must be a non-empty string")
    if result.get('uploads') is not None and not isinstance(result['uploads'], list):
        errors.append("'uploads' must be a list or None")
    responses = result.get('responses')
    if not isinstance(responses, list) or not responses:
        errors.append("'responses' must be a non-empty list")
        return errors
    for index, response in enumerate(responses):
        errors.extend(_validate_response(response, f'responses[{index}]'))
    return errors


def _validate_response(response, prefix):
    if not isinstance(response, dict):
        return [f'{prefix} must be a dict']
    errors = []
    for key in ('paragraph', 'preamble', 'raw_markdown'):
        if key in response and not isinstance(response[key], str):
            errors.append(f'{prefix}.{key} must be a string')
    if not any(response.get(key) for key in ('preamble', 'raw_markdown', 'records')):
        errors.append(f"{prefix} needs 'records', 'preamble' or 'raw_markdown'")
    render = response.get('render')
    if render is not None and render not in RENDERS:
        errors.append(f"{prefix}.render must be one of {', '.join(RENDERS)}")
    if response.get('tone') is not None and response['tone'] not in TONES:
        errors.append(f"{prefix}.tone must be one of {', '.join(TONES)}")
    records = response.get('records')
    if records is None:
        return errors
    if not isinstance(records, list):
        return errors + [f'{prefix}.records must be a list']
    for index, record in enumerate(records):
        errors.extend(_validate_record(record, f'{prefix}.records[{index}]'))
    if render == 'table' and not errors and not _same_shape(records):
        errors.append(f"{prefix}.render 'table' needs records with the same field names")
    if not errors and _ungrouped_after_group(records):
        errors.append(f"{prefix} has a field without a 'group' after a grouped one; ungrouped fields go first")
    return errors


def _ungrouped_after_group(records):
    """Whether a field without a group follows one with a group: it would land under that group's header."""
    grouped = False
    for record in records:
        for field in record['fields']:
            if field.get('group'):
                grouped = True
            elif grouped:
                return True
    return False


def _validate_record(record, prefix):
    if not isinstance(record, dict) or not isinstance(record.get('fields'), list) or not record['fields']:
        return [f"{prefix} must be a dict with a non-empty 'fields' list"]
    errors = []
    for index, field in enumerate(record['fields']):
        where = f'{prefix}.fields[{index}]'
        if not isinstance(field, dict):
            errors.append(f'{where} must be a dict')
            continue
        if not isinstance(field.get('name'), str) or not field['name'].strip():
            errors.append(f'{where}.name must be a non-empty string')
        if 'value' not in field:
            errors.append(f"{where} has no 'value'")
        if 'stixtype' in field and not isinstance(field['stixtype'], str):
            errors.append(f'{where}.stixtype must be a string')
        if 'group' in field and (not isinstance(field['group'], str) or not field['group'].strip()):
            errors.append(f'{where}.group must be a non-empty string')
    return errors


# --- Rendering ----------------------------------------------------------------

# Mattermost takes at most 10 files on one post (server 6.0 and later).
MAX_UPLOADS = 10

def render_structured(result):
    """Render a VALID structured result; see validate_structured()."""
    parts = [f"**{_one_line(result['source'])}**"]
    for response in result['responses']:
        if response.get('paragraph'):
            parts.append(f"#### {_one_line(response['paragraph'])}")
        if response.get('preamble'):
            parts.append(response['preamble'])
        if response.get('records'):
            parts.append(_render_records(response['records'], response.get('render')))
        if response.get('raw_markdown'):
            parts.append(response['raw_markdown'])
    message = {'text': '\n\n'.join(parts)}
    card = render_card(result)
    if card:
        message['card'] = card
    uploads = result.get('uploads') or []
    if uploads:
        message['uploads'] = uploads[:MAX_UPLOADS]
    messages = [message]
    # Past the files one post can carry, the rest go on posts of their own.
    for start in range(MAX_UPLOADS, len(uploads), MAX_UPLOADS):
        part = uploads[start:start + MAX_UPLOADS]
        messages.append({'text': f"{parts[0]}: files {start + 1} to {start + len(part)} of {len(uploads)}",
                         'uploads': part})
    return {'messages': messages}


def _names(record):
    return [field['name'] for field in record['fields']]


def _same_shape(records):
    return all(_names(record) == _names(records[0]) for record in records)


def render_card(result):
    """A VALID structured result as a post with message attachments, or None.

    The same data as the text, for a channel that shows cards: the post's
    message is the source and the first section's preamble (attachments are
    not searchable, the message is), and every section is one attachment. A
    field/value section becomes the attachment's fields, with a full-width
    field named after each group where one starts; several records
    become one line each in the attachment's text. A card never holds a table. A field value is formatted by
    format_field(card=True): Mattermost renders Markdown and mentions in an
    attachment, so data keeps its code span there too, but as sent, its pipes
    and backticks included.
    """
    source = _one_line(result['source'])
    head, attachments = [f'**{source}**'], []
    for index, response in enumerate(result['responses']):
        text = []
        if response.get('preamble'):
            (head if index == 0 else text).append(response['preamble'])
        attachment = {'fallback': source}
        records = response.get('records')
        if records and _render_kind(records, response.get('render')) == 'kv':
            attachment['fields'] = _card_fields(records)
        elif records:
            text.append(_render_card_lines(records))
        if response.get('raw_markdown'):
            text.append(response['raw_markdown'])
        if not text and 'fields' not in attachment:
            continue
        if text:
            attachment['text'] = '\n\n'.join(text)
        if response.get('paragraph'):
            attachment['title'] = _one_line(response['paragraph'])
        if response.get('tone'):
            attachment['color'] = TONES[response['tone']]
        attachments.append(attachment)
    if not attachments:
        return None
    return {'text': '\n\n'.join(head), 'attachments': attachments}


def _card_fields(records):
    """A field/value section as card fields: two side by side when both are short, a header where a group starts.

    Mattermost shows a field's title as plain text and puts a field that is not
    short on a row of its own, so a group's header is a full-width field with
    the group as its title and no value.
    """
    fields, group = [], None
    for record in records:
        for field in record['fields']:
            if field.get('group') and field['group'] != group:
                group = field['group']
                fields.append({'title': _one_line(group), 'value': '', 'short': False})
            fields.append({'title': _one_line(field['name']), 'value': format_field(field, card=True),
                           'short': len(str(field['value'])) <= SHORT_VALUE})
    return fields


def _render_card_lines(records):
    """Several records in a card: one bullet a record, its fields side by side."""
    return '\n'.join(
        '- ' + ' · '.join(f"**{_cell_markdown(field['name'])}**: {format_field(field, card=True)}"
                          for field in record['fields'])
        for record in records)


def _render_kind(records, render):
    if render is not None:
        return render
    if len(records) == 1:
        return 'kv'
    return 'table' if _same_shape(records) else 'list'


def _render_records(records, render):
    render = _render_kind(records, render)
    if render == 'table':
        return _render_table(records)
    if render == 'kv':
        return _render_kv(records)
    return _render_list(records)


def _row(cells):
    return '| ' + ' | '.join(cells) + ' |'


def _render_table(records):
    names = _names(records[0])
    lines = [_row(_cell_markdown(name) for name in names), _row([':-'] * len(names))]
    lines.extend(_row(format_field(field) for field in record['fields']) for record in records)
    return '\n'.join(lines)


def _render_kv(records):
    lines, group = [_row(('Field', 'Value')), _row((':-', ':-'))], None
    for record in records:
        for field in record['fields']:
            if field.get('group') and field['group'] != group:
                group = field['group']
                lines.append(_row((f'***{_cell_markdown(group)}***', '')))
            lines.append(_row((f"**{_cell_markdown(field['name'])}**", format_field(field))))
    return '\n'.join(lines)


def _render_list(records):
    blocks = []
    for record in records:
        blocks.append('\n'.join(
            f"- **{_cell_markdown(field['name'])}**: {format_field(field)}" for field in record['fields']))
    return '\n\n'.join(blocks)


def format_field(field, card=False):
    """One field's value, ready for a table cell or a list item, or with card=True for a card."""
    stixtype = field.get('stixtype') or ''
    if stixtype == MARKDOWN:
        return _cell_markdown(field['value']) or '-'
    value = defang_ioc(field['value'], stixtype)
    return _card_code(value) if card else _code(value)


def _one_line(text):
    return ' '.join(str(text).split())


def _cell_markdown(text):
    """Markdown the module wrote, kept to one line and one table cell."""
    if text is None:
        return ''
    return _one_line(text).replace('|', '/')


def _code(text):
    """Data inside a code span it cannot leave (the house _cell() rule).

    In a table a pipe would end the cell, code span or not: it becomes a broken
    bar, which still reads as one.
    """
    text = str(text).replace('`', '').replace('|', '\u00a6').replace('\r', '').replace('\n', ' ')
    if not text.strip():
        return '-'
    return f'`{text}`'


def _card_code(text):
    """Data in a card: as sent, on one line, inside a code span it cannot leave.

    A card holds no table, so a pipe stays a pipe. A code span ends at the
    first run of exactly as many backticks as opened it, so it is opened with
    one more than the longest run in the value; a space keeps a backtick at
    either end from joining the fence, and Markdown drops that space again.
    """
    text = ' '.join(str(text).splitlines())
    if not text.strip():
        return '-'
    fence = '`' * (max(map(len, re.findall('`+', text)), default=0) + 1)
    if text.startswith('`') or text.endswith('`'):
        text = f' {text} '
    return f'{fence}{text}{fence}'
