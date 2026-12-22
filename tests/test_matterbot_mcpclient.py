"""Tests for the AI analyst's MCP mode: matterbot_mcpclient.py and its wiring
in matterbot.py.

The unit tests stand in for the MCP session, so they run on the standard
library. The last class starts the real HTTP server and uses the real SDK.
"""

import ast
import asyncio
import contextlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ai_analyst
import matterbot_core
import matterbot_mcpclient
import test_matterbot_keys as keys_tests

MATTERBOT = ROOT / 'matterbot.py'
URL = 'https://mcp.example.test/mcp'
KEY = 'mbk_NOTAREALKEY0001'


class Part(object):
    def __init__(self, text):
        self.text = text


class Result(object):
    def __init__(self, texts, is_error=False):
        self.content = [Part(text) for text in texts]
        self.is_error = is_error


class Tool(object):
    def __init__(self, name):
        self.name = name


class Listed(object):
    def __init__(self, names):
        self.tools = [Tool(name) for name in names]


class FakeServer(object):
    """Stands in for sdk_session(): records what it was asked, answers as told."""

    def __init__(self, names=('crtsh', 'abuseipdb', 'ioc_lookup', 'list_modules')):
        self.names = list(names)
        self.answer = Result(['| a | b |'])
        self.fail = None
        self.delay = 0
        self.connections = []
        self.calls = []

    @contextlib.asynccontextmanager
    async def connect(self, url, key, timeout):
        self.connections.append((url, key))
        if self.fail:
            raise self.fail
        yield self

    async def list_tools(self):
        return Listed(self.names)

    async def call_tool(self, name, arguments):
        self.calls.append((name, arguments))
        if self.delay:
            await asyncio.sleep(self.delay)
        return self.answer


class Clock(object):
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class McpToolsTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeServer()
        self.clock = Clock()
        self.tools = matterbot_mcpclient.McpTools(URL, KEY, connect=self.server.connect, clock=self.clock)
        self.registry = {'crtsh': {'aitool': True}, 'abuseipdb': {'aitool': True}, 'shodan': {'aitool': True}}

    def refresh(self, **kwargs):
        return asyncio.run(self.tools.refresh(**kwargs))

    def call(self, name='crtsh', query='example.com'):
        return asyncio.run(self.tools.call(name, query))

    def test_no_tool_is_offered_before_the_server_has_answered(self):
        self.assertEqual(self.tools.filter(self.registry), {})

    def test_the_servers_list_narrows_the_registry_and_cannot_add_to_it(self):
        self.server.names = ['crtsh', 'abuseipdb', 'made_up_by_the_server', 'ioc_lookup']
        with self.assertLogs('MatterBot', level='INFO'):
            self.refresh()
        self.assertEqual(sorted(self.tools.filter(self.registry)), ['abuseipdb', 'crtsh'])
        # The entries are the local ones: descriptions and types are not the server's to set.
        self.assertIs(self.tools.filter(self.registry)['crtsh'], self.registry['crtsh'])

    def test_the_list_is_fetched_once_until_it_is_due_again(self):
        with self.assertLogs('MatterBot', level='INFO'):
            self.refresh()
            self.refresh()
            self.clock.now += matterbot_mcpclient.DEFAULT_REFRESH - 1
            self.refresh()
            self.assertEqual(len(self.server.connections), 1)
            self.server.names = ['crtsh']
            self.clock.now += 2
            self.refresh()
        self.assertEqual(len(self.server.connections), 2)
        self.assertEqual(sorted(self.tools.filter(self.registry)), ['crtsh'])

    def test_a_server_that_cannot_be_asked_leaves_the_last_list_and_is_retried_soon(self):
        with self.assertLogs('MatterBot', level='INFO'):
            self.refresh()
        self.server.fail = ConnectionError(f'cannot connect to {URL}')
        self.clock.now += matterbot_mcpclient.DEFAULT_REFRESH + 1
        with self.assertLogs('MatterBot', level='ERROR') as logs:
            self.refresh()
            self.refresh()                                   # not hammered
        self.assertEqual(len(logs.output), 1)
        self.assertIn('the tools it last saw', logs.output[0])
        self.assertEqual(sorted(self.tools.filter(self.registry)), ['abuseipdb', 'crtsh'])
        self.server.fail = None
        self.server.names = ['abuseipdb']
        self.clock.now += matterbot_mcpclient.RETRY_AFTER + 1
        with self.assertLogs('MatterBot', level='INFO'):
            self.refresh()
        self.assertEqual(sorted(self.tools.filter(self.registry)), ['abuseipdb'])

    def test_a_server_that_never_answered_means_no_tools_and_says_so(self):
        self.server.fail = ConnectionError('refused')
        with self.assertLogs('MatterBot', level='ERROR') as logs:
            self.refresh()
        self.assertIn('the AI has no tools', logs.output[0])
        self.assertEqual(self.tools.filter(self.registry), {})

    def test_a_call_sends_the_indicator_as_query_with_the_key(self):
        self.assertEqual(self.call('crtsh', 'example.com'), '| a | b |')
        self.assertEqual(self.server.calls, [('crtsh', {'query': 'example.com'})])
        self.assertEqual(self.server.connections, [(URL, KEY)])

    def test_several_text_parts_are_joined_and_other_content_is_left_out(self):
        self.server.answer = Result(['first', 'second'])
        self.server.answer.content.insert(1, object())       # an image, a resource link
        self.assertEqual(self.call(), 'first\nsecond')
        self.server.answer = Result([])
        self.assertEqual(self.call(), '')
        self.server.answer.content = None
        self.assertEqual(self.call(), '')

    def test_a_refusal_by_the_server_is_passed_on_in_its_own_words(self):
        refusal = str(matterbot_core.QuotaExceeded('crtsh', 600, 60, 'per_hour', key='ai-analyst'))
        self.server.answer = Result([refusal], is_error=True)
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            text = self.call()
        self.assertEqual(text, refusal)
        self.assertIn('MCP server refused crtsh', logs.output[0])
        # ...and the analyst's footer reports it for what it is.
        self.assertEqual(ai_analyst._result_status(text), 'rate limited')

    def test_a_failure_says_nothing_about_why_to_the_model(self):
        self.server.fail = RuntimeError(f'401 Unauthorized for {URL} with Bearer {KEY}')
        with self.assertLogs('MatterBot', level='ERROR'):
            text = self.call()
        self.assertEqual(text, 'The crtsh lookup failed with an internal error.')
        self.server.fail = None
        self.server.answer = Result([], is_error=True)
        with self.assertLogs('MatterBot', level='WARNING'):
            self.assertEqual(self.call(), 'The crtsh lookup failed with an internal error.')

    def test_a_window_goes_to_the_server_only_when_there_is_one(self):
        asyncio.run(self.tools.call_outcome('ripewhois', 'AS64500', '90d'))
        asyncio.run(self.tools.call_outcome('crtsh', 'example.com'))
        self.assertEqual(self.server.calls, [('ripewhois', {'query': 'AS64500', 'window': '90d'}),
                                             ('crtsh', {'query': 'example.com'})])

    def test_the_outcome_of_a_call_for_the_lookup_records(self):
        outcome = lambda: asyncio.run(self.tools.call_outcome('crtsh', 'example.com'))   # noqa: E731
        self.assertEqual(outcome(), ('| a | b |', 'ok'))
        self.server.answer = Result([])
        self.assertEqual(outcome(), ('', 'empty'))
        refusal = str(matterbot_core.QuotaExceeded('crtsh', 600, 60, 'per_hour', key='ai-analyst'))
        self.server.answer = Result([refusal], is_error=True)
        with self.assertLogs('MatterBot', level='WARNING'):
            self.assertEqual(outcome(), (refusal, 'limited'))
            self.server.answer = Result(['There is no `crtsh` tool available.'], is_error=True)
            self.assertEqual(outcome()[1], 'error')
        self.server.fail = RuntimeError('reset')
        with self.assertLogs('MatterBot', level='ERROR'):
            self.assertEqual(outcome()[1], 'error')

    def test_a_slow_server_is_given_up_on(self):
        tools = matterbot_mcpclient.McpTools(URL, KEY, timeout=0.05, connect=self.server.connect)
        self.server.delay = 5
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            text = asyncio.run(tools.call('crtsh', 'example.com'))
            self.assertEqual(asyncio.run(tools.call_outcome('crtsh', 'example.com'))[1], 'timeout')
        self.assertEqual(text, 'The crtsh lookup timed out.')
        self.assertIn('timed out after 0.05s', logs.output[0])

    def test_the_key_is_not_logged(self):
        self.server.fail = ConnectionError('refused')
        with self.assertLogs('MatterBot', level='INFO') as logs:
            self.refresh()
            self.server.fail = None
            self.refresh(force=True)
            self.call()
            self.server.answer = Result(['no'], is_error=True)
            self.call()
        self.assertTrue(logs.output)
        self.assertNotIn(KEY, '\n'.join(logs.output))

    def test_settings_that_cannot_work_are_refused_at_start(self):
        for url, key in ((None, KEY), ('', KEY), ('mcp.example.test/mcp', KEY), ('ftp://x/mcp', KEY),
                         (URL, None), (URL, ''), (URL, 42)):
            with self.assertRaises(ValueError, msg=(url, key)):
                matterbot_mcpclient.McpTools(url, key)

    def test_sending_the_key_in_the_clear_to_another_host_is_warned_about(self):
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            matterbot_mcpclient.McpTools('http://mcp.example.test/mcp', KEY)
        self.assertIn('unencrypted', logs.output[0])
        self.assertNotIn(KEY, logs.output[0])
        with self.assertNoLogs('MatterBot', level='WARNING'):
            matterbot_mcpclient.McpTools('http://127.0.0.1:8765/mcp', KEY)
            matterbot_mcpclient.McpTools(URL, KEY)


def _method(name):
    source = MATTERBOT.read_text()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(source, node)
    raise AssertionError(name)


class BotWiringTests(unittest.TestCase):
    def test_the_mode_is_off_unless_asked_for_and_a_wrong_value_stops_the_bot(self):
        source = _method('__init__')
        self.assertIn("tools = ai_config.get('tools') or 'inprocess'", source)
        self.assertIn("raise ValueError('AI.tools must be \"inprocess\" or \"mcp\"')", source)
        self.assertLess(source.index('self._ai_mcp = None'), source.index("if tools == 'mcp':"))
        # The SDK-using module is imported only on that path.
        self.assertLess(source.index("if tools == 'mcp':"), source.index('import matterbot_mcpclient'))
        self.assertNotIn('matterbot_mcpclient', MATTERBOT.read_text().split('\nclass ', 1)[0])

    def test_the_registry_is_narrowed_and_the_call_goes_to_the_server(self):
        registry = _method('_ai_registry')
        self.assertIn('return self._ai_mcp.filter(registry)', registry)
        run = _method('_ai_run_tool')
        self.assertLess(run.index('return await self._ai_mcp.call_outcome(module, *params[:2])'),
                        run.index('self._runner.run_outcome('))

    def test_the_analyst_itself_is_not_touched(self):
        # Its gates sit before run_tool is called; MCP mode replaces run_tool only.
        source = (ROOT / 'ai_analyst.py').read_text()
        self.assertNotIn('mcp', source.lower())

    def test_the_tool_list_is_looked_at_before_a_question_is_handled(self):
        source = _method('handle_post')
        self.assertLess(source.index('await self._ai_mcp.refresh()'), source.index('await self.ai.handle('))

    def test_packaging_config_and_imports(self):
        self.assertIn('"matterbot_mcpclient"', (ROOT / 'pyproject.toml').read_text())
        for name in ('config.defaults.yaml', 'config.container.yaml'):
            block = (ROOT / name).read_text().split('\nAI:', 1)[1]
            for setting in ('tools: "inprocess"', 'mcp_url: ""', 'mcp_key: ""', 'mcp_timeout: 45'):
                self.assertIn(setting, block, (name, setting))
        tree = ast.parse((ROOT / 'matterbot_mcpclient.py').read_text())
        imported = {alias.name.split('.')[0] for node in tree.body if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split('.')[0] for node in tree.body if isinstance(node, ast.ImportFrom)}
        self.assertLessEqual(imported, set(sys.stdlib_module_names))


@unittest.skipUnless(keys_tests.HAVE_HTTP, 'needs the mcp SDK with its HTTP parts, ConfigArgParse and PyYAML')
class EndToEndTests(unittest.TestCase):
    """McpTools with the real SDK session, against the real server process."""

    setUp = keys_tests.HttpEndToEndTests.setUp
    cli = keys_tests.HttpEndToEndTests.cli
    issue = keys_tests.HttpEndToEndTests.issue
    start = keys_tests.HttpEndToEndTests.start

    def test_the_analysts_key_decides_its_tools_and_its_calls_run_on_the_server(self):
        key = self.issue('ai-analyst', 'modules=domains,leaky', 'per_hour=3')
        self.start()
        tools = matterbot_mcpclient.McpTools(self.url, key, timeout=20)
        local = {name: {'aitool': True} for name in ('domains', 'addresses', 'leaky', 'big')}

        async def scenario():
            await tools.refresh()
            out = {'tools': sorted(tools.filter(local))}
            out['ok'] = await tools.call('domains', 'example.com')
            out['leaky'] = await tools.call('leaky', 'example.com')
            out['not-mine'] = await tools.call('addresses', '8.8.8.8')
            out['over'] = [await tools.call('domains', f'{n}.example') for n in range(3)]
            return out

        with self.assertLogs('MatterBot', level='INFO'):
            out = asyncio.run(scenario())
        self.assertEqual(out['tools'], ['domains', 'leaky'])
        self.assertIn('domains saw example.com', out['ok'])
        self.assertIn('as key:ai-analyst in mcp', out['ok'])
        self.assertNotIn('NOTAREALKEY0001', out['leaky'])
        self.assertEqual(out['not-mine'], 'There is no `addresses` tool available.')
        # Two calls were spent above; the key allows three an hour.
        self.assertIn('domains saw 0.example', out['over'][0])
        self.assertIn('the budget of key `ai-analyst`, 3 calls per hour, is used up', out['over'][1])
        self.assertEqual(ai_analyst._result_status(out['over'][2]), 'rate limited')

        # The key is revoked: calls fail without saying why, and the tool list
        # cannot be refreshed.
        self.cli('revoke', 'ai-analyst')
        with self.assertLogs('MatterBot', level='ERROR') as logs:
            text = asyncio.run(tools.call('domains', 'example.com'))
            asyncio.run(tools.refresh(force=True))
        self.assertEqual(text, 'The domains lookup failed with an internal error.')
        self.assertNotIn(key, '\n'.join(logs.output))


if __name__ == '__main__':
    unittest.main()
