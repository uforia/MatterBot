"""render_audit.py: where a command module puts a value into its Markdown, and whether it is escaped (#430)."""

import contextlib
import io
import json
import sys
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import render_audit  # noqa: E402

CELL = '''
def _cell(value):
    return str(value).replace('`', '').replace('|', '/').replace('\\n', ' ').replace('\\r', '')
'''


def sites(source):
    return [(site['kind'], site['context'], site['value'], site['missing'])
            for site in render_audit.audit_source(textwrap.dedent(source))]


class ContextTests(unittest.TestCase):
    def test_an_api_value_in_a_code_span(self):
        self.assertEqual(sites('''
            def process(command, channel, username, params, files, conn):
                data = fetch()
                return {'messages': [{'text': f"Owner: `{data['owner']}`"}]}
        '''), [('breakout', 'code', "data['owner']", ['`', '\n'])])

    def test_in_a_table_cell_a_newline_counts_too(self):
        self.assertEqual(sites('''
            def render(row):
                return f"| **Name** | `{row['name']}` |"
        '''), [('breakout', 'code-cell', "row['name']", ['`', '|', '\n'])])

    def test_a_code_block_needs_its_fence_broken(self):
        found = sites('''
            def render(body):
                return "```\\n" + body + "\\n```"
        ''')
        self.assertEqual(found, [('breakout', 'fence', 'body', ['```'])])

    def test_percent_and_format_are_read_like_f_strings(self):
        found = sites('''
            def render(data):
                a = 'Seen as `%s` on %d hosts' % (data['name'], data['count'])
                b = 'Tag: `{}`'.format(data['tag'])
                c = 'Tag: `{tag}`'.format(tag=data['tag'])
                return a + b + c
        ''')
        self.assertEqual([(kind, context, value) for kind, context, value, _ in found],
                         [('breakout', 'code', "data['name']"), ('breakout', 'code', "data['tag']"),
                          ('breakout', 'code', "data['tag']")])

    def test_outside_a_code_span_a_value_is_exposed(self):
        found = sites('''
            def render(data):
                lines = [f"| {data['a']} | x |", f"> {data['b']}", f"## {data['c']}",
                         f"[{data['d']}](https://x.example/{data['e']})", f"Said: {data['f']}"]
                return lines
        ''')
        self.assertEqual([(kind, context) for kind, context, _, _ in found],
                         [('exposed', 'cell'), ('exposed', 'quote'), ('exposed', 'heading'),
                          ('exposed', 'link-text'), ('exposed', 'link-url'), ('exposed', 'plain')])


class EscapeTests(unittest.TestCase):
    def test_the_shared_helpers(self):
        self.assertEqual(sites('''
            from matterbot_formatting import sanitize_inline, sanitize_block
            def render(data):
                return f"`{sanitize_inline(data['a'])}`" + "```\\n" + sanitize_block(data['b']) + "\\n```"
        '''), [])

    def test_the_modules_own_cell_function(self):
        self.assertEqual(sites(CELL + '''
def render(data):
    return f"| **Name** | `{_cell(data['name'])}` |"
'''), [])

    def test_a_cell_function_that_keeps_newlines(self):
        # circlpdns, honeydb and threatbook on 2026-12-14.
        self.assertEqual(sites('''
            def _cell(value):
                return str(value).replace('`', '').replace('|', '/')
            def render(data):
                return f"| **Name** | `{_cell(data['name'])}` |"
        '''), [('breakout', 'code-cell', "_cell(data['name'])", ['\n'])])

    def test_a_value_escaped_when_it_was_assigned(self):
        self.assertEqual(sites(CELL + '''
def render(data):
    name = _cell(data['name'])
    return f"`{name}`"
'''), [])

    def test_a_pattern_compiled_at_the_top_of_the_module(self):
        # censys: _STRIP_RE.sub(' ', text), with the pattern in a constant.
        self.assertEqual(sites('''
            import re
            _STRIP_RE = re.compile('[`|\\n\\r]')
            def _plain(value, limit=60):
                text = ''.join(c for c in str(value) if c.isprintable())
                text = _STRIP_RE.sub(' ', text).strip()
                return text[:limit] + ('[...]' if len(text) > limit else '')
            def render(data):
                return f"`{_plain(data['name'])}`"
        '''), [])

    def test_only_printable_characters_leaves_no_newline(self):
        self.assertEqual(sites('''
            def _clean(value):
                return ''.join(c for c in str(value).replace('`', '') if c.isprintable())
            def render(data):
                return f"`{_clean(data['a'])}`"
        '''), [])

    def test_a_chain_of_replace_calls_in_place(self):
        self.assertEqual(sites('''
            def render(data):
                return f"`{str(data['a']).replace('`', '').replace(chr(10), ' ')}`"
        '''), [('breakout', 'code', "str(data['a']).replace('`', '').replace(chr(10), ' ')", ['\n'])])


class LeftOutTests(unittest.TestCase):
    def test_numbers_and_the_modules_own_words(self):
        self.assertEqual(sites('''
            SUBCOMMANDS = ('a', 'b')
            def render(data):
                return (f"`{len(data)}` `{SUBCOMMANDS}` `{data['score']:.2f}` `{type(data).__name__}`"
                        + ', '.join(f"`{k}`" for k in SUBCOMMANDS) + f" `{', '.join(SUBCOMMANDS)}`")
        '''), [])

    def test_strings_that_never_reach_a_message(self):
        self.assertEqual(sites('''
            import logging, requests
            log = logging.getLogger('x')
            def lookup(data):
                log.info(f"looked up `{data['a']}`")
                url = settings.APIURL['x']['url'] + data['b']
                requests.get(f"https://api.example/{data['c']}")
                headers = {'Authorization': f"Bearer {data['d']}"}
                raise ValueError(f"bad `{data['e']}`")
        '''), [])

    def test_the_users_own_query_is_an_echo(self):
        found = sites('''
            def process(command, channel, username, params, files, conn):
                target = params[0].strip()
                return f"No records for `{target}`."
        ''')
        self.assertEqual(found, [('echo-breakout', 'code', 'target', ['`', '\n'])])


class SpanTests(unittest.TestCase):
    """Text whose every value is in a code span it cannot leave is not exposed where it goes."""

    def exposed(self, source):
        return [(kind, value) for kind, _context, value, _missing in sites(CELL + source)]

    def test_a_code_function_and_its_calls(self):
        self.assertEqual(self.exposed('''
def _code(value):
    text = _cell(value).strip()
    return f"`{text}`" if text else ''

def render(row):
    return f"| {_code(row['name'])} | {_code(row['owner'])} |" + 'Error: ' + _code(row['error'])
'''), [])

    def test_spans_in_branches_joins_and_named_text(self):
        self.assertEqual(self.exposed('''
def render(rows, extra):
    names = [f"`{_cell(row['name'])}`" for row in rows]
    kind = f"`{_cell(rows[0]['kind'])}`" if rows else '-'
    line = '- ' + ', '.join(names[:5]) + (f" — `{_cell(extra)}`" if extra else '')
    return f"{line} ({kind})"
'''), [])

    def test_a_list_counts_by_everything_added_to_it(self):
        self.assertEqual(self.exposed('''
def spanned(rows):
    cells = []
    for row in rows:
        cells.append('`' + _cell(row) + '`')
    cells += [f"`{_cell(rows[0])}`"]
    return '| ' + ' | '.join(cells) + ' |'

def one_is_not(rows):
    names = []
    for row in rows:
        names.append(f"`{_cell(row['id'])}`")
        names.append(f"@{row['username']}")
    return 'Admins: ' + ', '.join(names)
'''), [('exposed', "row['username']"), ('exposed', "', '.join(names)")])

    def test_a_list_handed_on_may_get_anything(self):
        self.assertEqual(self.exposed('''
def passed(rows):
    cells = []
    fill(cells, rows)
    return '| ' + ' | '.join(cells) + ' |'

def aliased(rows):
    cells = []
    alias = cells or []
    alias.append(rows[0])
    return '| ' + ' | '.join(cells) + ' |'

def item_set(rows):
    cells = [f"`{_cell(row)}`" for row in rows]
    cells[0] = rows[0]
    return '| ' + ' | '.join(cells) + ' |'
'''), [('exposed', "' | '.join(cells)")] * 3)

    def test_a_parameter_is_its_callers_value(self):
        self.assertEqual(self.exposed('''
def render(text, data):
    if not text:
        text = f"`{_cell(data)}`"
    return 'Said: ' + text
'''), [('exposed', 'text')])

    def test_what_can_still_leave_its_span(self):
        found = self.exposed('''
def _code(value):
    return '`' + _cell(value) + '`'

def _raw(value):
    return '`' + str(value) + '`'

def render(data):
    return ('Cut: ' + _code(data['a'])[:20] + ' Raw: ' + _raw(data['b']) + ' Lone: ' + LONE
            + f" [x](https://x.example/{_code(data['c'])})")

def separator(data):
    items = [f"`{_cell(x)}`" for x in data]
    return 'Sep: ' + '`'.join(items)

def unclosed(data):
    opened = '`' + _cell(data)
    return 'Open: ' + opened

def touching(data):
    pair = f"`{_cell(data['d'])}``{_cell(data['e'])}`"
    return 'Touching: ' + pair

def lone(data):
    tick = '`'
    return 'Odd: ' + tick + f"{_code(data)}"
''')
        self.assertEqual(found, [
            ('breakout', 'str(value)'),             # _raw() itself
            ('exposed', "_code(data['a'])[:20]"),   # a slice can cut off the closing backtick
            ('exposed', "_raw(data['b'])"),          # str() leaves the backticks in
            ('exposed', "_code(data['c'])"),         # a link address: a span is no help there
            ('exposed', "'`'.join(items)"),           # a backtick between the items
            ('exposed', 'opened'),                     # a span opened and never closed
            ('exposed', 'pair'),                       # two spans touching: an empty one opens a run of three
            ('exposed', 'tick'),                       # a lone backtick opens a span of its own
        ])


class RepositoryTests(unittest.TestCase):
    """Against the real modules: it reads all of them, and finds what is known to be there."""

    @classmethod
    def setUpClass(cls):
        cls.sites = render_audit.audit(ROOT)

    def test_every_module_is_read(self):
        modules = {path.parent.name for path in (ROOT / 'commands').glob('*/command.py')}
        self.assertLessEqual({site['module'] for site in self.sites}, modules)
        self.assertGreater(len({site['module'] for site in self.sites}), 50)

    def test_table_cells_that_are_escaped_completely_are_not_listed(self):
        # loldrivers' _cell() drops newlines too. It stays legacy (#468); honeydb and circlpdns were the
        # examples until they returned fields.
        loldrivers = [site['value'] for site in self.sites if site['module'] == 'loldrivers']
        self.assertTrue(loldrivers)
        self.assertNotIn('_cell(value)', loldrivers)

    def test_the_shared_cell_function_is_recognised(self):
        # In a code span it is enough; outside one, its text is still Markdown (exposed). fullhunt stays
        # legacy (#468); apivoid and threatbook were the examples until they returned fields.
        fullhunt = [site for site in self.sites if site['module'] == 'fullhunt' and '_cell(' in site['value']]
        self.assertTrue(fullhunt)
        self.assertEqual([site for site in fullhunt if 'breakout' in site['kind']], [])

    def test_code_spans_are_recognised(self):
        # sslmate puts every API value in its table through _code(); welcome lists @usernames.
        sslmate = [site['value'] for site in self.sites if site['module'] == 'sslmate']
        self.assertEqual([value for value in sslmate if value.startswith('_code(')], [])
        welcome = [site['value'] for site in self.sites if site['module'] == 'welcome']
        self.assertIn("', '.join(names)", welcome)

    def test_the_summary_and_the_listing(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            render_audit.main(['--root', str(ROOT)])
        self.assertRegex(out.getvalue().splitlines()[-1], r'^\d+ modules: \d+ breakout, \d+ exposed, ')
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            render_audit.main(['--root', str(ROOT), '--module', 'loldrivers', '--json'])
        listed = json.loads(out.getvalue())
        self.assertTrue(listed and all(site['module'] == 'loldrivers' for site in listed))


if __name__ == '__main__':
    unittest.main()
