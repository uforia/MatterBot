"""`!help` and `!map` answer with a card, like a module's lookup: matterbot_help.py."""

import ast
import pathlib
import unittest

import matterbot_help
import matterbot_structured

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

MODULES = {
    'abuseipdb': ['@abuseipdb', '@ioc'],
    'alienvault': ['@alienvault', '@av', '@ioc'],
    'apivoid': ['@apivoid', '@av'],
    'onlyioc': ['@ioc'],
}
GREYNOISE = {
    'binds': ['@greynoise', '@gn'],
    'help': {
        'DEFAULT': {'args': None, 'desc': 'Query the GreyNoise API.'},
        'community': {'args': '<ip address>', 'desc': 'A Community lookup.'},
        'riot': {'args': '<ip address>', 'desc': 'A RIOT lookup.'},
    },
}
CRTSH = {'binds': ['@crtsh', '@cs', '@ioc'],
         'help': {'DEFAULT': {'args': '<domain>', 'desc': 'Certificates of a domain.'}}}


def card(result):
    message = matterbot_structured.to_legacy(result)['messages'][0]
    return message['card']['text'], message['card']['attachments']


def fields(attachment):
    return {field['title']: field['value'] for field in attachment.get('fields', [])}


class OverviewTests(unittest.TestCase):
    def test_what_to_type_first_then_every_module_here(self):
        text, (start, *groups) = card(matterbot_help.overview(MODULES, ai='@ai', seen='@seen'))
        self.assertEqual(text, '**MatterBot help**\n\nWhat you can use here: 4 modules, by what they look up. '
                               'Other channels can have other modules.')
        self.assertEqual(start['title'], 'Start here')
        self.assertEqual(fields(start), {
            'Ask up to 3 sources at once': '`@ioc <indicator>`',
            'Ask the AI analyst': '`@ai <question>`',
            'Looked up before?': '`@seen <indicator>`',
            'How a command works': '`!help <command>`',
            'What each module does': '`!map`',
        })
        # A section a group, in the order of GROUPS; a module that is in none is under Other.
        self.assertEqual([(group['title'], [field['title'] for field in group['fields']]) for group in groups], [
            ('Any indicator: IP, domain, URL, hash (2)', ['alienvault', 'apivoid']),
            ('IP addresses and networks (1)', ['abuseipdb']),
            ('Other (1)', ['onlyioc'])])
        self.assertTrue(all('text' not in group for group in groups))

    def test_one_module_is_not_modules(self):
        text = card(matterbot_help.overview({'apivoid': ['@apivoid']}))[0]
        self.assertIn('What you can use here: 1 module, by', text)

    def test_ioc_is_named_once_not_under_every_module(self):
        modules = {}
        for group in card(matterbot_help.overview(MODULES))[1][1:]:
            modules.update(fields(group))
        self.assertEqual(modules['abuseipdb'], '`@abuseipdb`')
        self.assertEqual(modules['alienvault'], '`@alienvault` `@av`')
        # Unless it is all the module answers to.
        self.assertEqual(modules['onlyioc'], '`@ioc`')

    def test_the_short_binds_sit_side_by_side(self):
        for attachment in card(matterbot_help.overview(MODULES, ai='@ai'))[1]:
            self.assertTrue(all(field['short'] for field in attachment['fields']), attachment['title'])

    def test_what_does_not_work_here_is_not_offered(self):
        start = fields(card(matterbot_help.overview({'apivoid': ['@apivoid']}))[1][0])
        self.assertEqual(list(start), ['How a command works', 'What each module does'])
        start = fields(card(matterbot_help.overview({'abuseipdb': ['@ioc']}, mcp='@mcp'))[1][0])
        self.assertIn('Look up an indicator', start)
        self.assertEqual(start['MCP keys'], '`@mcp`')

    def test_no_module_here_is_said_so(self):
        text, (start, modules) = card(matterbot_help.overview({}))
        self.assertEqual(text, '**MatterBot help**\n\nWhat you can use here.')
        self.assertEqual(modules, {'fallback': 'MatterBot help', 'text': 'No module is bound here.',
                                   'title': 'Modules here'})

    def test_with_cards_off_the_same_help_is_text(self):
        text = matterbot_structured.to_legacy(matterbot_help.overview(MODULES))['messages'][0]['text']
        self.assertIn('#### Start here', text)
        self.assertIn('#### IP addresses and networks (1)', text)
        self.assertIn('| **alienvault** | `@alienvault` `@av` |', text)


class CommandHelpTests(unittest.TestCase):
    def test_a_module_with_how_to_type_it_and_its_other_binds(self):
        text, attachments = card(matterbot_help.command_help(['@cs'], {'crtsh': CRTSH}))
        self.assertEqual(text, '**Help for `@cs`**')
        self.assertEqual(attachments, [{
            'fallback': 'Help for `@cs`', 'title': 'crtsh', 'text': 'Certificates of a domain.',
            'fields': [{'title': 'Usage', 'value': '`@cs <domain>`', 'short': True},
                       {'title': 'Other binds', 'value': '`@crtsh` `@ioc`', 'short': True}]}])

    def test_subcommands_are_a_section_of_their_own(self):
        module, subcommands = card(matterbot_help.command_help(['@greynoise'], {'greynoise': GREYNOISE}))[1]
        self.assertEqual(fields(module), {'Usage': '`@greynoise`', 'Other binds': '`@gn`'})
        self.assertEqual(subcommands['title'], 'greynoise subcommands')
        self.assertEqual(subcommands['text'], '- `@greynoise community <ip address>`\n'
                                              '- `@greynoise riot <ip address>`\n\n'
                                              'Add one to `!help @greynoise` to see what it does.')

    def test_a_subcommand_asked_for_is_all_that_is_shown(self):
        attachments = card(matterbot_help.command_help(['@gn', 'riot'], {'greynoise': GREYNOISE}))[1]
        self.assertEqual(attachments, [{
            'fallback': 'Help for `@gn`', 'title': 'greynoise riot', 'text': 'A RIOT lookup.',
            'fields': [{'title': 'Usage', 'value': '`@gn riot <ip address>`', 'short': True}]}])

    def test_a_shared_bind_is_one_post_with_every_module_it_reaches(self):
        result = matterbot_help.command_help(['@ioc'], {'greynoise': dict(GREYNOISE, binds=['@ioc']), 'crtsh': CRTSH})
        messages = matterbot_structured.to_legacy(result)['messages']
        self.assertEqual(len(messages), 1)
        titles = [attachment['title'] for attachment in messages[0]['card']['attachments']]
        self.assertEqual(titles, ['crtsh', 'greynoise', 'greynoise subcommands'])

    def test_the_commands_that_are_no_module_bring_their_own_help(self):
        result = matterbot_help.command_help(['@seen', '@cs', '@mcp', '@cs'], {'crtsh': CRTSH},
                                             [('@seen', 'seen **usage**'), ('@mcp', '')])
        text, attachments = card(result)
        # '' is the help of a command that does not work for this user here: it is not named.
        self.assertEqual(text, '**Help for `@seen`, `@cs`**')
        self.assertEqual(attachments[0], {'fallback': 'Help for `@seen`, `@cs`', 'text': 'seen **usage**'})

    def test_a_module_that_names_its_own_bind_in_its_arguments_is_shown_it_once(self):
        grayhat = {'binds': ['@grayhat', '@ioc'], 'help': {'DEFAULT': {'args': '@grayhat <keyword>', 'desc': 'x'}}}
        for asked in ('@grayhat', '@ioc'):
            usage = fields(card(matterbot_help.command_help([asked], {'grayhat': grayhat}))[1][0])['Usage']
            self.assertEqual(usage, f'`{asked} <keyword>`')

    def test_nothing_known_says_nothing(self):
        self.assertIsNone(matterbot_help.command_help(['@nope'], {}))
        self.assertIsNone(matterbot_help.command_help(['@mcp'], {}, [('@mcp', '')]))
        # A module without a DEFAULT help, asked without a subcommand.
        self.assertIsNone(matterbot_help.command_help(['@x'], {'x': {'binds': ['@x'], 'help': {'sub': {}}}}))


VIRUSTOTAL = {'binds': ['@virustotal', '@vt', '@ioc'],
              'help': {'DEFAULT': {'args': '<ioc>', 'desc': 'Query VirusTotal | for the IoC.'}}}
HINT = '*Bot admins: `!bind` and `!unbind` take module names.*'


class MapTests(unittest.TestCase):
    def test_every_module_here_with_its_binds_and_what_it_does(self):
        text, attachments = card(matterbot_help.module_map({'virustotal': VIRUSTOTAL, 'crtsh': CRTSH}, channel='soc'))
        # ~soc: Mattermost makes it a link to the channel.
        self.assertEqual(text, '**Modules in ~soc**\n\n`!help @command` shows how one is used. '
                               'Other channels can have other modules.')
        self.assertEqual(attachments, [{
            'fallback': 'Modules in ~soc', 'title': 'Available here (2)',
            # Under its group's header, the groups in the order of GROUPS.
            'fields': [{'title': 'Any indicator: IP, domain, URL, hash', 'value': '', 'short': False},
                       # Its own name first, as the module gives them; a pipe cannot end a table cell.
                       {'title': 'virustotal', 'value': '`@virustotal` `@vt` `@ioc` · Query VirusTotal / for the IoC.',
                        'short': False},
                       {'title': 'Domains, DNS and certificates', 'value': '', 'short': False},
                       {'title': 'crtsh', 'value': '`@crtsh` `@cs` `@ioc` · Certificates of a domain.', 'short': False}]}])

    def test_a_bot_admin_also_sees_what_is_not_bound_here_and_how_to_bind_it(self):
        attachments = card(matterbot_help.module_map({'crtsh': CRTSH}, {'virustotal': VIRUSTOTAL}, 'SOC', HINT))[1]
        self.assertEqual([attachment.get('title') for attachment in attachments],
                         ['Available here (1)', 'Not bound here (1)', None])
        self.assertEqual(fields(attachments[1]), {'Any indicator: IP, domain, URL, hash': '',
                                                  'virustotal': '`@virustotal` `@vt` `@ioc` · Query VirusTotal / for the IoC.'})
        self.assertEqual(attachments[2]['text'], HINT)

    def test_a_direct_message_and_an_empty_channel(self):
        text, attachments = card(matterbot_help.module_map({}))
        self.assertTrue(text.startswith('**Modules in this direct message**'))
        self.assertEqual(attachments, [{'fallback': 'Modules in this direct message', 'title': 'Available here',
                                        'text': 'No module is bound here.'}])

    def test_a_module_without_help_still_shows_its_binds(self):
        attachments = card(matterbot_help.module_map({'bare': {'binds': ['@bare']}}, channel='x'))[1]
        self.assertEqual(fields(attachments[0]), {'Other': '', 'bare': '`@bare`'})

    def test_a_channel_name_mattermost_would_not_give_stays_in_a_code_span(self):
        text = card(matterbot_help.module_map({}, channel='a`b @all\nc'))[0]
        self.assertTrue(text.startswith('**Modules in `ab @all c`**'))

    def test_with_cards_off_the_same_list_is_text(self):
        text = matterbot_structured.to_legacy(matterbot_help.module_map({'crtsh': CRTSH}, channel='x'))['messages'][0]['text']
        self.assertIn('| ***Domains, DNS and certificates*** |  |', text)
        self.assertIn('| **crtsh** | `@crtsh` `@cs` `@ioc` · Certificates of a domain. |', text)


class GroupTests(unittest.TestCase):
    def test_every_module_is_in_one_group(self):
        # A new module: add its name to a group in matterbot_help.GROUPS.
        shipped = sorted(path.parent.name for path in (REPO_ROOT / 'commands').glob('*/defaults.py'))
        named = sorted(module for _, names in matterbot_help.GROUPS for module in names)
        self.assertEqual(named, shipped)

    def test_the_groups_keep_their_order_and_an_empty_one_is_left_out(self):
        self.assertEqual(matterbot_help.grouped(['shodan', 'mine', 'crtsh', 'diceroll', 'censys']), [
            ('Exposed hosts and services', ['censys', 'shodan']),
            ('Domains, DNS and certificates', ['crtsh']),
            ('Other', ['diceroll', 'mine'])])
        self.assertEqual(matterbot_help.GROUPS[-1][0], matterbot_help.OTHER)


class MapWiringTests(unittest.TestCase):
    """matterbot.py cannot be imported without Mattermost: what it hands module_map() is read from its source."""

    def setUp(self):
        source = (REPO_ROOT / 'matterbot.py').read_text()
        start = source.index("            if command in ('!map', '@map'):")
        self.block = source[start:source.index('        else:', start)]

    def test_only_a_bot_admin_sees_what_is_not_bound_here_and_the_hint(self):
        self.assertIn('admin = self.isadmin(userid)', self.block)
        self.assertIn('if module not in available} if admin else None,', self.block)
        self.assertIn('admin_hint=matterbot_admin.ADMIN_HINT if admin else None,', self.block)

    def test_available_is_what_this_user_may_use_here(self):
        self.assertIn('if self.isallowed_module(userid, module, chaninfo)}', self.block)

    def test_the_channel_is_named_by_its_name_and_a_direct_message_by_none(self):
        self.assertIn("channel=None if chaninfo['type'] == 'D' else channame,", self.block)


class SendWiringTests(unittest.TestCase):
    """The `!help` overview and `!map` are a card only with both settings on: read from matterbot.py's source."""

    def setUp(self):
        self.source = (REPO_ROOT / 'matterbot.py').read_text()
        start = self.source.index('    async def _send_result(')
        self.block = self.source[start:self.source.index('    async def ', start + 1)]

    def test_help_cards_is_read_for_a_listing_only_and_cards_off_still_gives_text(self):
        self.assertIn('async def _send_result(self, chanid, result, rootid, listing=False):', self.block)
        self.assertIn("        cards = options.Matterbot.get('cards', True)\n"
                      "        if listing:\n"
                      "            cards = cards and options.Matterbot.get('help_cards', True)\n", self.block)
        self.assertIn("card = message.get('card') if cards else None", self.block)

    def test_the_listings_are_the_map_and_the_help_without_a_command(self):
        self.assertEqual(self.source.count('listing=True'), 1)
        self.assertIn('                    help_cmd=options.Matterbot[\'helpcmds\'][0])\n'
                      '                await self._send_result(chanid, result, rootid, listing=True)', self.source)
        self.assertIn('await self._send_result(chanid, result, rootid, listing=not params)', self.source)

    def test_the_module_status_and_a_lookup_do_not_read_the_setting(self):
        self.assertIn('await self._send_result(chanid, self._module_status(params[1:]), rootid)', self.source)
        self.assertEqual(self.source.count("'help_cards'"), 1)

    def test_both_configs_name_the_setting(self):
        for name in ('config.defaults.yaml', 'config.container.yaml'):
            self.assertIn('\n  help_cards: True', (REPO_ROOT / name).read_text(), name)


def _defaults():
    """{module: (BINDS, HELP)} for every module whose defaults.py spells both out."""
    found = {}
    for path in sorted((REPO_ROOT / 'commands').glob('*/defaults.py')):
        values = {}
        for node in ast.parse(path.read_text()).body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], 'id', None) in ('BINDS', 'HELP'):
                try:
                    values[node.targets[0].id] = ast.literal_eval(node.value)
                except ValueError:
                    pass
        if 'BINDS' in values and isinstance(values.get('HELP'), dict):
            found[path.parent.name] = (values['BINDS'], values['HELP'])
    return found


class EveryModuleTests(unittest.TestCase):
    def test_every_module_help_renders(self):
        defaults = _defaults()
        self.assertGreater(len(defaults), 50)
        commands = {module: {'binds': binds, 'help': help_} for module, (binds, help_) in defaults.items()}
        overview = matterbot_help.overview({module: binds for module, (binds, _) in defaults.items()})
        self.assertEqual(matterbot_structured.validate_structured(overview), [])
        self.assertEqual(matterbot_structured.validate_structured(matterbot_help.module_map(commands, commands, 'x')), [])
        for module, (binds, help_) in defaults.items():
            for params in ([binds[0]], [binds[0]] + [name for name in help_ if name != 'DEFAULT'][:1]):
                with self.subTest(module=module, params=params):
                    result = matterbot_help.command_help(params, {module: commands[module]})
                    if result is not None:
                        self.assertEqual(matterbot_structured.validate_structured(result), [])

    def test_the_bot_does_not_take_its_own_help_for_commands(self):
        # With Matterbot.recursion on, the bot reads its own posts. A bind is a
        # command only as a word of its own; in a code span it never is.
        defaults = _defaults()
        binds = {bind for module_binds, _ in defaults.values() for bind in module_binds} | {'!help', '!map', '@ai'}
        commands = {module: {'binds': b, 'help': h} for module, (b, h) in defaults.items()}
        results = [matterbot_help.overview({module: b for module, (b, _) in defaults.items()}, ai='@ai'),
                   matterbot_help.command_help(['@ioc'], commands),
                   matterbot_help.module_map(commands, commands, 'x', HINT)]
        for module, (module_binds, help_) in defaults.items():
            for params in ([module_binds[0]], [module_binds[0]] + [name for name in help_ if name != 'DEFAULT'][:1]):
                results.append(matterbot_help.command_help(params, {module: commands[module]}))
        for result in filter(None, results):
            message = matterbot_structured.to_legacy(result)['messages'][0]
            posted = [message['text'], message['card']['text']]
            for attachment in message['card']['attachments']:
                posted.append(attachment.get('text', ''))
                posted.extend(field['value'] for field in attachment.get('fields', []))
            for text in posted:
                for line in text.splitlines():
                    self.assertFalse(set(word.lower() for word in line.split()) & binds, line)


if __name__ == '__main__':
    unittest.main()
