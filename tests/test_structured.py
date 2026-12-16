"""A structured module result renders to the legacy shape, and data stays data."""

import re
import unittest

from matterbot_structured import (
    MalformedResponse,
    is_structured,
    render_card,
    render_structured,
    to_legacy,
    validate_structured,
)

HOSTILE = 'ZQ1` @all [p](https://evil.example/p) ZQ2|ZQ3\nZQ4'


def _field(name, value, stixtype=None, group=None):
    field = {'name': name, 'value': value}
    if stixtype is not None:
        field['stixtype'] = stixtype
    if group is not None:
        field['group'] = group
    return field


def _result(*records, **response):
    response = dict(response)
    if records:
        response['records'] = [{'fields': list(fields)} for fields in records]
    return {'source': 'Example source', 'responses': [response]}


def _text(result):
    return to_legacy(result)['messages'][0]['text']


class PassThroughTests(unittest.TestCase):
    def test_a_legacy_result_is_returned_untouched(self):
        legacy = {'messages': [{'text': 'ok'}]}
        self.assertIs(legacy, to_legacy(legacy))

    def test_no_result_stays_no_result(self):
        self.assertIsNone(to_legacy(None))

    def test_only_a_dict_with_responses_is_structured(self):
        self.assertTrue(is_structured({'responses': []}))
        for other in (None, 'responses', ['responses'], {'messages': []}):
            self.assertFalse(is_structured(other))


class RenderTests(unittest.TestCase):
    def test_one_record_is_a_field_value_table(self):
        text = _text(_result([_field('Owner', 'Example Org'), _field('Count', 3)]))
        self.assertEqual(text, '\n'.join((
            '**Example source**',
            '',
            '| Field | Value |',
            '| :- | :- |',
            '| **Owner** | `Example Org` |',
            '| **Count** | `3` |',
        )))

    def test_records_of_one_shape_are_a_table(self):
        text = _text(_result([_field('Host', 'a'), _field('Port', 80)],
                             [_field('Host', 'b'), _field('Port', 443)]))
        self.assertEqual(text.split('\n')[2:], [
            '| Host | Port |',
            '| :- | :- |',
            '| `a` | `80` |',
            '| `b` | `443` |',
        ])

    def test_records_of_different_shapes_are_a_list(self):
        text = _text(_result([_field('Host', 'a')], [_field('Hash', 'ff'), _field('Size', 1)]))
        self.assertEqual(text.split('\n')[2:], [
            '- **Host**: `a`',
            '',
            '- **Hash**: `ff`',
            '- **Size**: `1`',
        ])

    def test_the_render_hint_overrides_the_guess(self):
        records = ([_field('Host', 'a')], [_field('Host', 'b')])
        self.assertIn('- **Host**: `a`', _text(_result(*records, render='list')))
        self.assertIn('| **Host** | `b` |', _text(_result(*records, render='kv')))
        self.assertIn('| Host |', _text(_result([_field('Host', 'a')], render='table')))

    def test_sections_keep_their_order_and_their_parts(self):
        result = {'source': 'S', 'responses': [
            {'paragraph': 'First', 'preamble': 'Intro for `x`:', 'records': [{'fields': [_field('A', 1)]}]},
            {'paragraph': 'Second', 'raw_markdown': '```\nplain\n```'},
        ]}
        self.assertEqual(_text(result), '\n\n'.join((
            '**S**',
            '#### First',
            'Intro for `x`:',
            '| Field | Value |\n| :- | :- |\n| **A** | `1` |',
            '#### Second',
            '```\nplain\n```',
        )))

    def test_uploads_travel_with_the_message(self):
        uploads = [{'filename': 'report.txt', 'bytes': b'x'}]
        result = dict(_result([_field('A', 1)]), uploads=uploads)
        self.assertEqual(to_legacy(result)['messages'][0]['uploads'], uploads)
        self.assertNotIn('uploads', to_legacy(_result([_field('A', 1)]))['messages'][0])

    def test_past_ten_uploads_the_rest_go_on_posts_of_ten(self):
        # Mattermost takes at most 10 files on one post.
        uploads = [{'filename': f'{n}.txt', 'bytes': b'x'} for n in range(23)]
        messages = to_legacy(dict(_result([_field('A', 1)]), uploads=uploads))['messages']
        self.assertEqual([m.get('uploads') for m in messages], [uploads[:10], uploads[10:20], uploads[20:]])
        self.assertIn('card', messages[0])
        self.assertEqual([m['text'] for m in messages[1:]], ['**Example source**: files 11 to 20 of 23', '**Example source**: files 21 to 23 of 23'])
        self.assertNotIn('card', messages[1])

    def test_ten_uploads_stay_on_one_post(self):
        uploads = [{'filename': f'{n}.txt', 'bytes': b'x'} for n in range(10)]
        messages = to_legacy(dict(_result([_field('A', 1)]), uploads=uploads))['messages']
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]['uploads'], uploads)

    def test_an_empty_value_is_a_dash(self):
        for empty in (None, '', '   '):
            self.assertIn('| **A** | - |', _text(_result([_field('A', empty)])))


class TypeTests(unittest.TestCase):
    def test_network_indicators_are_defanged(self):
        text = _text(_result([
            _field('IP', '8.8.8.8', 'ipv4-addr'),
            _field('Domain', 'example.com', 'domain-name'),
            _field('URL', 'https://example.com/a', 'url'),
        ]))
        self.assertIn('| **IP** | `8[.]8.8.8` |', text)
        self.assertIn('| **Domain** | `example[.]com` |', text)
        self.assertIn('| **URL** | `hxxps://example[.]com/a` |', text)

    def test_an_unknown_or_missing_type_changes_nothing(self):
        text = _text(_result([_field('A', 'example.com', 'x-mb:whatever'), _field('B', 'example.com')]))
        self.assertIn('| **A** | `example.com` |', text)
        self.assertIn('| **B** | `example.com` |', text)

    def test_module_markdown_is_not_wrapped_in_a_code_span(self):
        text = _text(_result([_field('Verdict', ':warning: Listed', 'x-mb:markdown')]))
        self.assertIn('| **Verdict** | :warning: Listed |', text)


class HostileDataTests(unittest.TestCase):
    """A field value is an API's text: it must stay inside its code span."""

    def _assert_contained(self, text, lines_expected):
        lines = text.split('\n')
        self.assertEqual(len(lines), lines_expected, text)
        cell = '`ZQ1 @all [p](https://evil.example/p) ZQ2¦ZQ3 ZQ4`'
        hits = [line for line in lines if 'ZQ1' in line]
        self.assertEqual(len(hits), 1)
        self.assertIn(cell, hits[0])
        self.assertNotIn('@all', hits[0].replace(cell, ''))

    def test_in_a_field_value_table(self):
        self._assert_contained(_text(_result([_field('Owner', HOSTILE)])), 5)

    def test_in_a_table(self):
        records = ([_field('Owner', HOSTILE)], [_field('Owner', 'b')])
        self._assert_contained(_text(_result(*records)), 6)

    def test_in_a_list(self):
        self._assert_contained(_text(_result([_field('Owner', HOSTILE)], render='list')), 3)

    def test_in_a_typed_value(self):
        for stixtype in ('ipv4-addr', 'domain-name', 'url', 'file:hashes.SHA-256', 'x-mb:date'):
            with self.subTest(stixtype=stixtype):
                lines = _text(_result([_field('Owner', HOSTILE, stixtype)])).split('\n')
                self.assertEqual(len(lines), 5)
                self.assertRegex(lines[4], r'^\| \*\*Owner\*\* \| `[^`|]*` \|$')

    def test_a_value_that_is_not_text_is_rendered_as_its_str(self):
        # The API decides the type of a value; a surprise must not fail the lookup.
        lines = _text(_result([_field('A', {'k': 'a|b`'}), _field('B', ['x', 1]), _field('C', False)])).split('\n')
        self.assertEqual(lines[4:], ["| **A** | `{'k': 'a¦b'}` |", "| **B** | `['x', 1]` |", '| **C** | `False` |'])

    def test_a_field_name_cannot_add_a_cell_or_a_line(self):
        lines = _text(_result([_field('a|b\nc', 'v')])).split('\n')
        self.assertEqual(lines[4], '| **a/b c** | `v` |')

    def test_module_markdown_cannot_add_a_cell_or_a_line(self):
        lines = _text(_result([_field('Verdict', 'a|b\nc', 'x-mb:markdown')])).split('\n')
        self.assertEqual(lines[4], '| **Verdict** | a/b c |')

    def test_a_group_name_cannot_add_a_cell_or_a_line(self):
        lines = _text(_result([_field('A', '1', group='a|b\nc')])).split('\n')
        self.assertEqual(lines[4], '| ***a/b c*** |  |')


class GroupTests(unittest.TestCase):
    """A field's group starts a block: a header row in the text, a full-width field in the card."""

    FIELDS = [_field('Seen', 'today'), _field('A', '1', group='DNS'), _field('NS', '2', group='DNS'),
              _field('Issuer', 'X', group='Certificate'), _field('Report', 'r', group='DNS')]

    def test_a_header_row_where_a_group_starts(self):
        lines = _text(_result(self.FIELDS)).split('\n')
        self.assertEqual(lines[4:], [
            '| **Seen** | `today` |',
            '| ***DNS*** |  |', '| **A** | `1` |', '| **NS** | `2` |',
            '| ***Certificate*** |  |', '| **Issuer** | `X` |',
            '| ***DNS*** |  |', '| **Report** | `r` |',
        ])

    def test_a_full_width_header_field_where_a_group_starts(self):
        card = to_legacy(_result(self.FIELDS))['messages'][0]['card']
        self.assertEqual([(field['title'], field['value'], field['short']) for field in card['attachments'][0]['fields']], [
            ('Seen', '`today`', True),
            ('DNS', '', False), ('A', '`1`', True), ('NS', '`2`', True),
            ('Certificate', '', False), ('Issuer', '`X`', True),
            ('DNS', '', False), ('Report', '`r`', True),
        ])

    def test_a_group_name_in_a_card_is_one_line(self):
        card = to_legacy(_result([_field('A', '1', group='Two\nlines')]))['messages'][0]['card']
        self.assertEqual(card['attachments'][0]['fields'][0], {'title': 'Two lines', 'value': '', 'short': False})

    def test_a_table_or_a_list_shows_no_groups(self):
        records = ([_field('Host', 'a', group='Zgroup')], [_field('Host', 'b', group='Zgroup')])
        for render in ('table', 'list'):
            with self.subTest(render=render):
                result = _result(*records, render=render)
                self.assertNotIn('Zgroup', _text(result))
                self.assertNotIn('Zgroup', str(to_legacy(result)['messages'][0].get('card')))


class CardTests(unittest.TestCase):
    def _card(self, result):
        return to_legacy(result)['messages'][0]['card']

    def test_one_record_becomes_the_fields_of_one_attachment(self):
        card = self._card(_result([_field('Owner', 'Example Ltd'), _field('Address', '192.0.2.1', 'ipv4-addr')],
                                  preamble='Lookup of `192.0.2.1`:'))
        self.assertEqual(card, {
            'text': '**Example source**\n\nLookup of `192.0.2.1`:',
            'attachments': [{'fallback': 'Example source', 'fields': [
                {'title': 'Owner', 'value': '`Example Ltd`', 'short': True},
                {'title': 'Address', 'value': '`192[.]0.2.1`', 'short': True},
            ]}],
        })

    def test_the_text_is_unchanged_by_the_card(self):
        result = _result([_field('Owner', 'Example Ltd')], preamble='Lookup:')
        self.assertEqual(_text(result), '**Example source**\n\nLookup:\n\n'
                         '| Field | Value |\n| :- | :- |\n| **Owner** | `Example Ltd` |')

    def test_a_long_value_takes_the_full_width(self):
        card = self._card(_result([_field('Short', 'x' * 28), _field('Long', 'x' * 29)]))
        self.assertEqual([field['short'] for field in card['attachments'][0]['fields']], [True, False])

    def test_several_records_are_one_line_each_and_never_a_table(self):
        records = ([_field('Host', 'a.example'), _field('Seen', '2026-12-01')],
                   [_field('Host', 'b.example'), _field('Seen', '2026-12-02')])
        for render in (None, 'table', 'list'):
            with self.subTest(render=render):
                attachment = self._card(_result(*records, **({'render': render} if render else {})))['attachments'][0]
                self.assertNotIn('fields', attachment)
                self.assertEqual(attachment['text'],
                                 '- **Host**: `a.example` · **Seen**: `2026-12-01`\n'
                                 '- **Host**: `b.example` · **Seen**: `2026-12-02`')
                self.assertNotIn('|', attachment['text'])

    def test_hostile_data_in_a_record_line_stays_in_its_code_span(self):
        text = self._card(_result([_field('Host', HOSTILE)], [_field('Host', 'b.example')]))['attachments'][0]['text']
        self.assertEqual(text.count('\n'), 1)
        self.assertNotIn('@all', re.sub(r'(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)', '', text))

    def test_every_section_is_an_attachment_with_its_heading_and_tone(self):
        result = {'source': 'Example source', 'responses': [
            {'preamble': 'First.', 'records': [{'fields': [_field('A', '1')]}], 'tone': 'danger'},
            {'paragraph': 'Second section', 'preamble': 'Second.', 'raw_markdown': 'After.',
             'records': [{'fields': [_field('B', '2')]}], 'tone': 'good'},
        ]}
        card = self._card(result)
        self.assertEqual(card['text'], '**Example source**\n\nFirst.')
        first, second = card['attachments']
        self.assertEqual((first['color'], second['color']), ('#D24B4E', '#3DB887'))
        self.assertNotIn('title', first)
        self.assertNotIn('text', first)
        self.assertEqual(second['title'], 'Second section')
        self.assertEqual(second['text'], 'Second.\n\nAfter.')
        self.assertEqual(second['fields'], [{'title': 'B', 'value': '`2`', 'short': True}])

    def test_a_result_with_nothing_but_a_first_preamble_has_no_card(self):
        result = _result(preamble='Nothing found.')
        self.assertIsNone(render_card(result))
        self.assertNotIn('card', to_legacy(result)['messages'][0])

    def test_a_later_section_with_only_text_is_still_an_attachment(self):
        result = {'source': 'Example source', 'responses': [
            {'records': [{'fields': [_field('A', '1')]}]}, {'preamble': 'Attached: `x.zip`'}]}
        self.assertEqual(self._card(result)['attachments'][1], {'fallback': 'Example source',
                                                                'text': 'Attached: `x.zip`'})

    def test_hostile_data_stays_in_its_code_span_in_a_card(self):
        card = self._card(_result([_field('Owner', HOSTILE), _field('Site', HOSTILE, 'url')]))
        owner, site = card['attachments'][0]['fields']
        self.assertEqual(owner['value'], '``ZQ1` @all [p](https://evil.example/p) ZQ2|ZQ3 ZQ4``')
        for value in (owner['value'], site['value']):
            # One code span: it ends at the first run of exactly as many backticks as opened it.
            fence = re.match('`+', value).group()
            inner = value[len(fence):-len(fence)]
            self.assertTrue(value.endswith(fence) and not inner.endswith('`') and not inner.startswith('`'), value)
            self.assertLess(max(map(len, re.findall('`+', inner)), default=0), len(fence), value)
            self.assertNotIn('\n', value)

    def test_a_card_shows_a_value_as_sent(self):
        # A card holds no table, so a pipe stays a pipe. The text shows it as a broken bar, and no backtick.
        for value, card, text in (('a | b', '`a | b`', '`a ¦ b`'),
                                  ('x`y', '``x`y``', '`xy`'),
                                  ('`lead', '`` `lead ``', '`lead`'),
                                  ('trail`', '`` trail` ``', '`trail`'),
                                  ('``two`` and `one`', '``` ``two`` and `one` ```', '`two and one`'),
                                  ('a\r\nb', '`a b`', '`a b`')):
            with self.subTest(value=value):
                result = _result([_field('Owner', value)])
                self.assertEqual(self._card(result)['attachments'][0]['fields'][0]['value'], card)
                self.assertIn(f'| **Owner** | {text} |', _text(result))

    def test_a_record_line_shows_a_value_as_sent(self):
        text = self._card(_result([_field('Host', 'a|b`c')], [_field('Host', 'b.example')]))['attachments'][0]['text']
        self.assertEqual(text, '- **Host**: ``a|b`c``\n- **Host**: `b.example`')

    def test_uploads_and_card_travel_together(self):
        result = _result([_field('A', '1')])
        result['uploads'] = [{'filename': 'a.txt', 'bytes': b'x'}]
        message = to_legacy(result)['messages'][0]
        self.assertIn('card', message)
        self.assertEqual(message['uploads'], result['uploads'])

    def test_an_unknown_tone_is_a_shape_error(self):
        errors = validate_structured(_result([_field('A', '1')], tone='red'))
        self.assertEqual(errors, ['responses[0].tone must be one of danger, warning, good'])


class ValidationTests(unittest.TestCase):
    def test_a_valid_result_has_no_errors(self):
        self.assertEqual([], validate_structured(_result([_field('A', 1)])))
        self.assertEqual([], validate_structured(_result(preamble='Nothing found.')))

    def test_each_shape_error_is_named(self):
        cases = (
            ({'responses': [{'preamble': 'x'}]}, "'source' must be a non-empty string"),
            ({'source': 'S', 'responses': []}, "'responses' must be a non-empty list"),
            ({'source': 'S', 'responses': ['x']}, 'responses[0] must be a dict'),
            ({'source': 'S', 'responses': [{}]}, "responses[0] needs 'records', 'preamble' or 'raw_markdown'"),
            (dict(_result(preamble='x'), messages=[]), "response has both 'messages' and 'responses'"),
            (dict(_result(preamble='x'), uploads='x'), "'uploads' must be a list or None"),
            (_result(preamble=1), 'responses[0].preamble must be a string'),
            (_result([_field('A', 1)], render='grid'), 'responses[0].render must be one of table, list, kv'),
            ({'source': 'S', 'responses': [{'records': 'x'}]}, 'responses[0].records must be a list'),
            ({'source': 'S', 'responses': [{'records': [{'fields': []}]}]},
             "responses[0].records[0] must be a dict with a non-empty 'fields' list"),
            (_result(['x']), 'responses[0].records[0].fields[0] must be a dict'),
            (_result([{'value': 1}]), 'responses[0].records[0].fields[0].name must be a non-empty string'),
            (_result([{'name': 'A'}]), "responses[0].records[0].fields[0] has no 'value'"),
            (_result([_field('A', 1, 5)]), 'responses[0].records[0].fields[0].stixtype must be a string'),
            (_result([_field('A', 1, group='')]), 'responses[0].records[0].fields[0].group must be a non-empty string'),
            (_result([_field('A', 1, group=5)]), 'responses[0].records[0].fields[0].group must be a non-empty string'),
            (_result([_field('A', 1, group='G'), _field('B', 1)]),
             "responses[0] has a field without a 'group' after a grouped one; ungrouped fields go first"),
            (_result([_field('A', 1)], [_field('B', 1)], render='table'),
             "responses[0].render 'table' needs records with the same field names"),
        )
        for result, expected in cases:
            with self.subTest(expected=expected):
                self.assertIn(expected, validate_structured(result))

    def test_a_malformed_result_is_refused_not_rendered(self):
        with self.assertRaises(MalformedResponse) as raised:
            to_legacy({'source': 'S', 'responses': [{}]})
        self.assertIn("responses[0] needs 'records'", str(raised.exception))

    def test_render_structured_is_what_to_legacy_returns(self):
        result = _result([_field('A', 1)])
        self.assertEqual(render_structured(result), to_legacy(result))


if __name__ == '__main__':
    unittest.main()
