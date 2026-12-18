"""render_audit.py: where a command module puts a value into its Markdown, and whether it is escaped (#430)."""

import contextlib
import io
import json
import sys
import tempfile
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


    def test_prose_is_not_exposed_where_it_starts_a_line(self):
        found = sites('''
            from matterbot_formatting import sanitize_prose
            def render(data):
                answer = sanitize_prose(data['a']).replace('\\n', '\\n> ')
                return [f"**Answer**:\\n> {answer}", f"Said:\\n{sanitize_prose(data['b'])}",
                        sanitize_prose(data['c']), f"Said: {sanitize_prose(data['d'])}",
                        f"- {sanitize_prose(data['e'])}", f"| {sanitize_prose(data['f'])} |"]
        ''')
        # Further along a line, a code block in it would not start one; a cell is a line too.
        self.assertEqual([(kind, context) for kind, context, _, _ in found],
                         [('exposed', 'plain'), ('exposed', 'plain'), ('exposed', 'cell')])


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


class CheckSeenTests(unittest.TestCase):
    """Checks the audit can follow: the module's own words, and a join of escaped items."""

    def test_a_loop_over_the_modules_own_words(self):
        self.assertEqual(sites('''
            SUBCOMMANDS = {'dns': 'DNS records', 'asn': 'AS lookup'}

            def usage():
                listed = ', '.join(f"`{k}`" for k in SUBCOMMANDS)
                for name in ('APIKEY', 'URL'):
                    note = f"Set `{name}` first."
                for key, label in SUBCOMMANDS.items():
                    line = f"`{key}`: {label}"
                return listed + note + line
        '''), [])

    def test_a_loop_over_anything_else_is_judged_as_before(self):
        found = sites('''
            def render(data):
                listed = ', '.join(f"`{k}`" for k in data['tags'])
                for name in data['names']:
                    note = f"Seen as `{name}`."
                return listed + note
        ''')
        self.assertEqual([(kind, value) for kind, _, value, _ in found], [('breakout', 'k'), ('breakout', 'name')])

    def test_a_loop_counts_only_in_its_own_scope(self):
        # The comprehension's `name` is its own: the one in the reply is the module's.
        found = sites('''
            name = fetch()

            def render():
                known = [name for name in ('a', 'b')]
                return f"`{name}` and {len(known)} more"
        ''')
        self.assertEqual([(kind, value) for kind, _, value, _ in found], [('breakout', 'name')])

    def test_a_name_bound_another_way_as_well_is_judged_as_before(self):
        found = sites('''
            def render(data):
                for k in ('a', 'b'):
                    pass
                k = data['k']
                return f"`{k}`"
        ''')
        self.assertEqual([(kind, value) for kind, _, value, _ in found], [('breakout', 'k')])

    def test_a_value_inside_if_it_is_one_of_the_modules_words(self):
        found = sites('''
            def reply(op, data):
                if op in ('add', 'remove'):
                    first = f"`{op}` done"
                if op in ('add', 'remove'):
                    op = data['op']
                    second = f"`{op}` done"
                if op not in ('add', 'remove'):
                    third = f"`{op}` is unknown"
                return first + second + third
        ''')
        self.assertEqual([(kind, value) for kind, _, value, _ in found], [('breakout', 'op'), ('breakout', 'op')])

    def test_a_join_of_escaped_items(self):
        found = sites(CELL + '''
def render(values):
    ok = '| `%s` |' % '`, `'.join(_cell(v) for v in values)
    lines = '| `%s` |' % '\\n'.join(_cell(v) for v in values)
    odd = '| `%s` |' % '`'.join(_cell(v) for v in values)
    raw = '| `%s` |' % '`, `'.join(v for v in values)
    return ok + lines + odd + raw
''')
        self.assertEqual([(kind, missing) for kind, _, _, missing in found],
                         [('breakout', ['\n']), ('breakout', ['`']), ('breakout', ['`', '|', '\n'])])


class CheckedListTests(unittest.TestCase):
    """render_audit_checked.json: breakout sites the module checks in a way the audit cannot follow."""

    MODULE = '''
        import re

        def process(command, channel, username, params, files, conn):
            if not re.fullmatch(r'[a-f0-9]{64}', params[0]):
                return {'messages': []}
            return _reply(params[0], fetch())

        def _reply(ident, data):
            return {'messages': [{'text': f"`{ident}`: `{data['name']}`"}]}
    '''

    def audit(self, entries):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'commands' / 'example').mkdir(parents=True)
            (root / 'commands' / 'example' / 'command.py').write_text(textwrap.dedent(self.MODULE))
            (root / render_audit.CHECKED).write_text(json.dumps({'checked': entries}))
            found = render_audit.audit(root)
            return [(site['kind'], site['value'], site.get('why')) for site in found], render_audit.stale_entries(found, root)

    def test_a_listed_site_is_checked_with_its_reason(self):
        entry = {'module': 'example', 'function': '_reply', 'value': 'ident', 'why': 'process() matches it first.'}
        found, stale = self.audit([entry])
        self.assertEqual(found, [('checked', 'ident', 'process() matches it first.'),
                                 ('breakout', "data['name']", None)])
        self.assertEqual(stale, [])

    def test_an_entry_names_one_function_and_one_value(self):
        elsewhere = {'module': 'example', 'function': 'process', 'value': 'ident', 'why': 'not this one'}
        found, stale = self.audit([elsewhere])
        self.assertEqual([kind for kind, _, _ in found], ['breakout', 'breakout'])
        self.assertEqual(stale, [elsewhere])


COUNTS = ROOT / 'tests' / 'fixtures' / 'render_audit_counts.json'
COUNTED = ('exposed', 'echo-breakout', 'echo-exposed')


class GateTests(unittest.TestCase):
    """The audit on every pull request (#430): what it finds may not grow unseen."""

    @classmethod
    def setUpClass(cls):
        cls.sites = render_audit.audit(ROOT)

    def test_every_breakout_site_is_escaped_or_checked(self):
        left = ['commands/%s/command.py:%d `%s` in %s() (%s; not taken out: %s)' % (
            site['module'], site['line'], site['value'], site['function'] or '<module>', site['context'],
            ', '.join(render_audit._show(c) for c in site['missing'])) for site in self.sites if site['kind'] == 'breakout']
        self.assertEqual(left, [], msg=(
            "\nThese values can end their code span or block and write Markdown of their own. Escape each with a "
            "helper from matterbot_formatting (sanitize_inline in a code span, sanitize_block in a block) or the "
            "module's _cell(). If the module checks the value first in a way the audit cannot follow, add it to "
            "render_audit_checked.json with what makes it safe."))

    def test_every_checked_entry_names_a_site(self):
        self.assertEqual(render_audit.stale_entries(self.sites, ROOT), [], msg=(
            "\nThese entries of render_audit_checked.json name no breakout site: the value is escaped now, or its "
            "function or its text changed. Remove the entry, or name the site again."))

    def test_every_checked_entry_says_why_once(self):
        entries = render_audit.checked_entries(ROOT)
        keys = [(entry['module'], entry['function'], entry['value']) for entry in entries]
        self.assertEqual(sorted(key for key in set(keys) if keys.count(key) > 1), [])
        self.assertEqual([entry for entry in entries if not str(entry.get('why') or '').strip()], [])

    def test_the_other_counts_stay_as_written(self):
        written = json.loads(COUNTS.read_text())['counts']
        found = {}
        for site in self.sites:
            if site['kind'] in COUNTED:
                module = found.setdefault(site['module'], {})
                module[site['kind']] = module.get(site['kind'], 0) + 1
        changed = ['%s %s: %d, written %d' % (module, kind, found.get(module, {}).get(kind, 0),
                                              written.get(module, {}).get(kind, 0))
                   for module in sorted(set(found) | set(written)) for kind in COUNTED
                   if found.get(module, {}).get(kind, 0) != written.get(module, {}).get(kind, 0)]
        self.assertEqual(changed, [], msg=(
            "\nA count that went up is a value from an API or the user that now reaches Markdown unescaped: "
            "escape it (`python3 render_audit.py --module <name>` lists the sites), or port the module to structured "
            "output (#468). A count that went down: write the new number in tests/fixtures/render_audit_counts.json."))


if __name__ == '__main__':
    unittest.main()
