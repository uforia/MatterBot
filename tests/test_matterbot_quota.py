"""Tests for the call limits and the lookup cache in matterbot_core.py.

The counters live in a SQLite file so that MatterBot and the MCP server, two
processes spending the same API keys, count together. These tests use a real
file in a temporary directory and a clock they control.
"""

import asyncio
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ai_analyst
import matterbot_core
import matterbot_mcp
from commands import cmdutils
from test_matterbot_core import SETTINGS, CommandTree

TABLE = '| Field | Value |\n| :- | :- |\n| a | b |'


class Clock(object):
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now

    def tick(self, seconds):
        self.now += seconds


class QuotaCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='mbquota-'))
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.clock = Clock()
        self.path = self.dir / 'state.db'

    def quota(self, **kwargs):
        return matterbot_core.Quota(self.path, clock=self.clock, **kwargs)


class LimitTests(QuotaCase):
    def test_calls_up_to_the_limit_are_let_through_and_the_next_is_refused(self):
        quota = self.quota()
        for _ in range(4):
            quota.acquire('vt', {'per_minute': 4})
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            quota.acquire('vt', {'per_minute': 4})
        self.assertEqual(refused.exception.window, 'per_minute')
        self.assertEqual(refused.exception.limit, 4)
        self.assertAlmostEqual(refused.exception.retry_after, 60)
        self.assertEqual(str(refused.exception),
                         'The `vt` lookup was not run: its limit of 4 calls per minute is used up. '
                         'Try again in 60 seconds.')

    def test_the_window_slides(self):
        quota = self.quota()
        quota.acquire('vt', {'per_minute': 2})
        self.clock.tick(40)
        quota.acquire('vt', {'per_minute': 2})
        self.clock.tick(10)
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            quota.acquire('vt', {'per_minute': 2})
        # Room again when the FIRST call is a minute old: 10 seconds from now.
        self.assertAlmostEqual(refused.exception.retry_after, 10)
        self.clock.tick(10.5)
        quota.acquire('vt', {'per_minute': 2})

    def test_a_refused_call_is_not_counted(self):
        quota = self.quota()
        quota.acquire('vt', {'per_minute': 1})
        for _ in range(5):
            with self.assertRaises(matterbot_core.QuotaExceeded):
                quota.acquire('vt', {'per_minute': 1})
        self.clock.tick(61)
        quota.acquire('vt', {'per_minute': 1})

    def test_every_window_is_enforced_and_the_longest_wait_is_not_hidden(self):
        quota = self.quota()
        limits = {'per_minute': 2, 'per_day': 3}
        quota.acquire('vt', limits)
        quota.acquire('vt', limits)
        self.clock.tick(61)
        quota.acquire('vt', limits)
        self.clock.tick(61)
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            quota.acquire('vt', limits)
        self.assertEqual(refused.exception.window, 'per_day')
        self.assertIn('per day', str(refused.exception))
        self.assertIn('24 hours', str(refused.exception))

    def test_modules_are_counted_apart(self):
        quota = self.quota()
        quota.acquire('vt', {'per_minute': 1})
        quota.acquire('shodan', {'per_minute': 1})
        with self.assertRaises(matterbot_core.QuotaExceeded):
            quota.acquire('vt', {'per_minute': 1})

    def test_a_module_without_limits_is_never_refused_and_writes_nothing(self):
        quota = self.quota()
        for _ in range(50):
            quota.acquire('free', None)
        import sqlite3
        db = sqlite3.connect(self.path)
        self.assertEqual(db.execute('SELECT COUNT(*) FROM calls').fetchone()[0], 0)
        db.close()

    def test_two_instances_on_one_file_share_the_count(self):
        # The bot and the MCP server.
        bot, server = self.quota(), self.quota()
        bot.acquire('vt', {'per_minute': 2})
        server.acquire('vt', {'per_minute': 2})
        for quota in (bot, server):
            with self.assertRaises(matterbot_core.QuotaExceeded):
                quota.acquire('vt', {'per_minute': 2})

    def test_another_process_shares_the_count(self):
        script = textwrap.dedent(f"""
            import sys
            sys.path.insert(0, {str(ROOT)!r})
            import matterbot_core
            quota = matterbot_core.Quota({str(self.path)!r})
            taken = 0
            for _ in range(10):
                try:
                    quota.acquire('vt', {{'per_day': 6}})
                    taken += 1
                except matterbot_core.QuotaExceeded:
                    pass
            print(taken)
        """)
        runs = [subprocess.Popen([sys.executable, '-c', script], stdout=subprocess.PIPE, text=True)
                for _ in range(3)]
        taken = [int(run.communicate(timeout=60)[0]) for run in runs]
        self.assertEqual(sum(taken), 6, taken)

    def test_threads_racing_for_the_last_calls_get_exactly_the_limit(self):
        quota = matterbot_core.Quota(self.path)
        taken, lock = [], threading.Lock()

        def worker():
            for _ in range(5):
                try:
                    quota.acquire('vt', {'per_day': 7})
                except matterbot_core.QuotaExceeded:
                    continue
                with lock:
                    taken.append(1)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(taken), 7)

    def test_old_calls_are_cleared_out(self):
        import sqlite3
        quota = self.quota()
        quota.acquire('vt', {'per_day': 100})
        self.clock.tick(86400 + 1)
        quota.acquire('vt', {'per_day': 100})
        db = sqlite3.connect(self.path)
        self.assertEqual(db.execute('SELECT COUNT(*) FROM calls').fetchone()[0], 1)
        db.close()


class BlockTests(QuotaCase):
    def test_a_blocked_module_is_refused_until_the_time_has_passed(self):
        quota = self.quota()
        self.assertEqual(quota.block('vt', 120), 120)
        for limits in (None, {'per_minute': 100}):
            with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
                quota.acquire('vt', limits)
            self.assertIsNone(refused.exception.window)
            self.assertEqual(str(refused.exception),
                             'The `vt` lookup was not run: the API behind it is rate limiting requests. '
                             'Try again in 2 minutes.')
        self.clock.tick(121)
        quota.acquire('vt', None)

    def test_no_retry_time_means_a_minute_and_absurd_ones_are_clamped(self):
        quota = self.quota()
        self.assertEqual(quota.block('a'), 60)
        self.assertEqual(quota.block('b', 0), 1)
        self.assertEqual(quota.block('c', 10 ** 9), 86400)

    def test_the_exception_reads_a_retry_after_header(self):
        self.assertEqual(cmdutils.RateLimited('30').retry_after, 30)
        self.assertEqual(cmdutils.RateLimited(12.5).retry_after, 12.5)
        self.assertEqual(cmdutils.RateLimited(-5).retry_after, 0)
        for value in (None, '', 'Wed, 21 Oct 2026 07:28:00 GMT'):
            self.assertIsNone(cmdutils.RateLimited(value).retry_after)


class CacheTests(QuotaCase):
    def test_a_result_is_returned_with_its_age_until_it_is_too_old(self):
        quota = self.quota()
        quota.cache_put('crtsh', 'example.com', 'result')
        self.clock.tick(100)
        self.assertEqual(quota.cache_get('crtsh', 'example.com', 900), ('result', 100))
        self.clock.tick(801)
        self.assertIsNone(quota.cache_get('crtsh', 'example.com', 900))

    def test_it_is_filed_per_module_and_per_query(self):
        quota = self.quota()
        quota.cache_put('crtsh', 'example.com', 'result')
        self.assertIsNone(quota.cache_get('other', 'example.com', 900))
        self.assertIsNone(quota.cache_get('crtsh', 'example.org', 900))

    def test_a_lifetime_of_zero_never_hits(self):
        quota = self.quota()
        quota.cache_put('crtsh', 'example.com', 'result')
        self.assertIsNone(quota.cache_get('crtsh', 'example.com', 0))

    def test_a_newer_result_replaces_the_older_one(self):
        quota = self.quota()
        quota.cache_put('crtsh', 'example.com', 'old')
        self.clock.tick(10)
        quota.cache_put('crtsh', 'example.com', 'new')
        self.assertEqual(quota.cache_get('crtsh', 'example.com', 900), ('new', 0))

    def test_only_results_are_worth_keeping(self):
        self.assertTrue(matterbot_core.worth_caching(TABLE))
        self.assertTrue(matterbot_core.worth_caching('x' * 401))
        for notice in ('', None, 'CIRCL Passive DNS is not configured. Set `user` and `key` in `settings.py`.',
                       "An error occurred in crtsh:\nError: 502 Server Error: Bad Gateway for url: https://crt.sh/",
                       'No IPinfo data found for `8.8.8.8`.'):
            self.assertFalse(matterbot_core.worth_caching(notice), notice)


class StoreTests(QuotaCase):
    def test_the_file_is_private_to_its_owner(self):
        self.quota()
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_a_store_that_cannot_be_opened_lets_calls_through_and_says_so_once(self):
        quota = matterbot_core.Quota(self.dir / 'no-such-directory' / 'state.db', clock=self.clock)
        with self.assertLogs('MatterBot', level='ERROR') as logs:
            for _ in range(3):
                quota.acquire('vt', {'per_minute': 1})
            self.assertIsNone(quota.cache_get('vt', 'x', 900))
            quota.cache_put('vt', 'x', 'y')
            quota.block('vt', 10)
        self.assertEqual(len(logs.output), 1)
        self.assertIn('carrying on without it', logs.output[0])

    def test_a_file_that_is_not_a_database_lets_calls_through(self):
        self.path.write_text('this is not sqlite ' * 100)
        quota = self.quota()
        with self.assertLogs('MatterBot', level='ERROR'):
            quota.acquire('vt', {'per_minute': 1})
            quota.acquire('vt', {'per_minute': 1})

    def test_config_can_switch_it_off_or_move_it(self):
        self.assertIsNone(matterbot_core.quota_from_config({'statefile': ''}))
        quota = matterbot_core.quota_from_config({'statefile': str(self.path), 'cache_seconds': 60})
        self.assertEqual(quota.path, str(self.path))
        self.assertEqual(quota.cache_seconds, 60)
        default = matterbot_core.quota_from_config({'statefile': str(self.path)})
        self.assertEqual(default.cache_seconds, 900)


class DeclarationTests(unittest.TestCase):
    def test_limits_are_read_and_multiplied_by_the_number_of_keys(self):
        self.assertEqual(matterbot_core.normalise_ratelimit({'per_minute': 4, 'per_day': 500}),
                         {'per_minute': 4, 'per_day': 500})
        self.assertEqual(matterbot_core.normalise_ratelimit({'per_minute': 4, 'per_hour': 10, 'keys': 3}),
                         {'per_minute': 12, 'per_hour': 30})
        self.assertIsNone(matterbot_core.normalise_ratelimit(None))

    def test_a_declaration_that_cannot_be_read_is_reported_not_silently_dropped(self):
        for bad in ('4/min', ['per_minute', 4], {'per_minutes': 4}, {'per_minute': 0}, {'per_minute': '4'},
                    {'per_minute': True}, {'per_minute': 4.5}):
            with self.assertLogs('MatterBot', level='ERROR') as logs:
                self.assertIsNone(matterbot_core.normalise_ratelimit(bad, 'vt'), bad)
            self.assertIn('vt', logs.output[0])
        with self.assertLogs('MatterBot', level='ERROR'):
            self.assertEqual(matterbot_core.normalise_ratelimit({'per_minute': 4, 'keys': 0}), {'per_minute': 4})
        with self.assertLogs('MatterBot', level='ERROR'):
            self.assertEqual(matterbot_core.normalise_ratelimit({'per_minute': 4, 'per_week': 9}), {'per_minute': 4})

    def test_cache_seconds(self):
        self.assertIsNone(matterbot_core.normalise_cache_seconds(None))
        self.assertEqual(matterbot_core.normalise_cache_seconds(0), 0)
        self.assertEqual(matterbot_core.normalise_cache_seconds(3600), 3600)
        for bad in (-1, '900', True):
            with self.assertLogs('MatterBot', level='ERROR'):
                self.assertIsNone(matterbot_core.normalise_cache_seconds(bad, 'vt'))

    def test_the_loader_reads_them_from_defaults_and_lets_settings_override(self):
        process = "def process(command, channel, username, params, files, conn):\n    return None\n"
        tree = CommandTree({
            'limited': {'defaults.py': "BINDS = ['@l']\nCHANS = ['any']\nRATELIMIT = {'per_minute': 4}\nCACHE_SECONDS = 60\n",
                        'command.py': SETTINGS + process},
            'overridden': {'defaults.py': "BINDS = ['@o']\nCHANS = ['any']\nRATELIMIT = {'per_minute': 4}\n",
                           'settings.py': "RATELIMIT = {'per_minute': 600, 'per_day': 20000}\nCACHE_SECONDS = 0\n",
                           'command.py': SETTINGS + process},
            'free': {'defaults.py': "BINDS = ['@f']\nCHANS = ['any']\n", 'command.py': SETTINGS + process},
        })
        self.addCleanup(tree.close)
        commands, _ = matterbot_core.load_commands(str(tree.dir))
        self.assertEqual(commands['limited']['ratelimit'], {'per_minute': 4})
        self.assertEqual(commands['limited']['cache_seconds'], 60)
        self.assertEqual(commands['overridden']['ratelimit'], {'per_minute': 600, 'per_day': 20000})
        self.assertEqual(commands['overridden']['cache_seconds'], 0)
        self.assertIsNone(commands['free']['ratelimit'])
        self.assertIsNone(commands['free']['cache_seconds'])
        # Reloaded from the module on every start, so never written to bindmap.json.
        saved = cmdutils.bindmap_entries(commands)
        self.assertNotIn('ratelimit', saved['limited'])
        self.assertNotIn('cache_seconds', saved['limited'])

    def test_no_module_in_the_repo_declares_a_limit_yet(self):
        # A default limit changes what an existing deployment may do. If this
        # fails, the number needs a source: see docs/OPERATIONS.md.
        declaring = [str(path.parent.name) for path in sorted((ROOT / 'commands').glob('*/defaults.py'))
                     if '\nRATELIMIT' in '\n' + path.read_text(encoding='utf-8', errors='replace')]
        self.assertEqual(declaring, [])


def _handler(text=TABLE, calls=None, error=None):
    def process(command, channame, username, params, files, conn):
        if calls is not None:
            calls.append(params)
        if error:
            raise error
        return {'messages': [{'text': text}]}
    return process


class RunnerTests(QuotaCase):
    def runner(self, entry=None, cache_seconds=900):
        quota = self.quota(cache_seconds=cache_seconds)
        runner = matterbot_core.CommandRunner(workers=2, timeout=5, quota=quota,
                                              commands={'mod': entry or {}})
        self.addCleanup(lambda: runner.executor.shutdown(wait=False, cancel_futures=True))
        return runner

    def chat(self, runner, process, params, files=()):
        return asyncio.run(runner.run(process, '@mod', 'chan', 'user', params, list(files), None, module='mod'))

    def model(self, runner, process, params, origin='ai'):
        return asyncio.run(runner.run_outcome('mod', process, '@mod', 'chan', 'user', params, origin=origin))

    def test_a_typed_command_over_the_limit_raises_and_does_not_run_the_module(self):
        calls = []
        runner = self.runner({'ratelimit': {'per_minute': 2}})
        self.chat(runner, _handler(calls=calls), ['a.example'])
        self.chat(runner, _handler(calls=calls), ['b.example'])
        with self.assertRaises(matterbot_core.QuotaExceeded):
            self.chat(runner, _handler(calls=calls), ['c.example'])
        self.assertEqual(len(calls), 2)

    def test_a_model_over_the_limit_is_told_so_and_the_module_is_not_run(self):
        calls = []
        runner = self.runner({'ratelimit': {'per_minute': 1}})
        self.assertEqual(self.model(runner, _handler(calls=calls), ['a.example']), (TABLE, 'ok'))
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            text, status = self.model(runner, _handler(calls=calls), ['b.example'], origin='mcp')
        self.assertEqual(status, 'limited')
        self.assertIn('its limit of 1 calls per minute is used up', text)
        self.assertEqual(len(calls), 1)
        self.assertIn('mcp: module mod not run for user=user: module limit per minute', logs.output[0])

    def test_typed_commands_and_models_share_one_count(self):
        runner = self.runner({'ratelimit': {'per_minute': 2}}, cache_seconds=0)
        self.chat(runner, _handler(), ['a.example'])
        self.model(runner, _handler(), ['b.example'])
        with self.assertLogs('MatterBot', level='WARNING'):
            self.assertEqual(self.model(runner, _handler(), ['c.example'])[1], 'limited')

    def test_a_model_gets_the_cached_result_and_no_call_is_spent(self):
        calls = []
        runner = self.runner({'ratelimit': {'per_minute': 1}})
        self.model(runner, _handler(calls=calls), ['example.com'])
        self.clock.tick(125)
        text, status = self.model(runner, _handler(calls=calls), ['example.com'])
        self.assertEqual(status, 'cached')
        self.assertEqual(text, TABLE + '\n\n_(result from 3 minutes ago)_')
        self.assertEqual(len(calls), 1)
        # ...and a third, immediately: the limit of one a minute was never touched.
        self.assertEqual(self.model(runner, _handler(calls=calls), ['example.com'])[1], 'cached')

    def test_a_typed_command_always_runs_but_leaves_its_result_for_the_model(self):
        calls = []
        runner = self.runner()
        self.chat(runner, _handler(calls=calls), ['Example[.]COM'])
        self.chat(runner, _handler(calls=calls), ['Example[.]COM'])
        self.assertEqual(len(calls), 2)
        # The model asks with the normalised form and finds what the person fetched.
        self.assertEqual(self.model(runner, _handler(calls=calls), ['example.com'])[1], 'cached')
        self.assertEqual(len(calls), 2)

    def test_what_is_not_a_plain_lookup_is_not_cached(self):
        runner = self.runner()
        self.chat(runner, _handler(), ['dns', 'example.com'])          # a subcommand
        self.chat(runner, _handler(), ['example.org'], files=['f'])    # an attachment
        self.chat(runner, _handler(text='No data found for `example.net`.'), ['example.net'])  # a notice
        for query in ('example.com', 'example.org', 'example.net'):
            self.assertEqual(self.model(runner, _handler(), [query])[1], 'ok', query)

    def test_a_credential_is_not_written_to_the_cache_file(self):
        runner = self.runner()
        leaky = TABLE + '\nsee https://api.example.test/v1?apikey=NOTAREALKEY0001'
        self.chat(runner, _handler(text=leaky), ['example.com'])
        self.assertNotIn(b'NOTAREALKEY0001', self.path.read_bytes())
        text, status = self.model(runner, _handler(), ['example.com'])
        self.assertEqual(status, 'cached')
        self.assertIn(matterbot_core.REDACTED, text)

    def test_a_modules_own_cache_seconds_wins_and_zero_switches_it_off(self):
        calls = []
        runner = self.runner({'cache_seconds': 0})
        self.model(runner, _handler(calls=calls), ['example.com'])
        self.assertEqual(self.model(runner, _handler(calls=calls), ['example.com'])[1], 'ok')
        self.assertEqual(len(calls), 2)
        short = self.runner({'cache_seconds': 30})
        self.model(short, _handler(), ['example.org'])
        self.clock.tick(31)
        self.assertEqual(self.model(short, _handler(), ['example.org'])[1], 'ok')

    def test_a_module_that_reports_a_429_is_left_alone_for_as_long_as_the_api_said(self):
        calls = []
        runner = self.runner()
        limited = _handler(calls=calls, error=cmdutils.RateLimited('90'))
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            text, status = self.model(runner, limited, ['example.com'])
        self.assertEqual(status, 'limited')
        self.assertIn('the API behind it is rate limiting requests. Try again in 90 seconds.', text)
        self.assertTrue(any('not calling it for 90s' in line for line in logs.output))
        # The next caller is refused without the module being run at all.
        with self.assertRaises(matterbot_core.QuotaExceeded):
            self.chat(runner, _handler(calls=calls), ['example.org'])
        self.assertEqual(len(calls), 1)
        self.clock.tick(91)
        self.chat(runner, _handler(calls=calls), ['example.org'])
        self.assertEqual(len(calls), 2)

    def test_failures_keep_their_status_and_are_not_cached(self):
        runner = self.runner()
        with self.assertLogs('MatterBot', level='ERROR'):
            self.assertEqual(self.model(runner, _handler(error=RuntimeError('boom')), ['example.com']),
                             ('The mod lookup failed with an internal error.', 'error'))
        self.assertEqual(self.model(runner, _handler(text=''), ['example.com']), ('', 'empty'))
        self.assertEqual(self.model(runner, _handler(), ['example.com'])[1], 'ok')

    def test_without_a_quota_nothing_changes(self):
        runner = matterbot_core.CommandRunner(workers=1, timeout=5)
        self.addCleanup(lambda: runner.executor.shutdown(wait=False))
        calls = []
        for _ in range(3):
            self.assertEqual(asyncio.run(runner.run_outcome('mod', _handler(calls=calls), '@mod', 'c', 'u',
                                                            ['example.com'])), (TABLE, 'ok'))
        self.assertEqual(len(calls), 3)
        self.assertFalse(self.path.exists())

    def test_an_unnamed_run_is_not_counted(self):
        # run() without module= is how anything that is not a command module is run.
        runner = self.runner({'ratelimit': {'per_minute': 1}})
        for _ in range(3):
            asyncio.run(runner.run(_handler(), '@mod', 'c', 'u', ['example.com'], [], None))


class AnalystStatusTests(unittest.TestCase):
    def test_a_lookup_that_was_not_run_is_not_reported_as_ok(self):
        for refused in (matterbot_core.QuotaExceeded('crtsh', 30, 4, 'per_minute'),
                        matterbot_core.QuotaExceeded('crtsh', 30)):
            self.assertEqual(ai_analyst._result_status(str(refused)), 'rate limited')

    def test_a_cached_result_is_still_ok(self):
        self.assertEqual(ai_analyst._result_status(TABLE + '\n\n_(result from 3 minutes ago)_'), 'ok')


class McpTests(QuotaCase):
    def service(self, **modules):
        tree = CommandTree({
            name: {'defaults.py': f"BINDS = ['@{name}']\nCHANS = ['any']\n{extra}",
                   'command.py': SETTINGS + textwrap.dedent(f"""
                       from commands import cmdutils
                       CALLS = []

                       @cmdutils.handles(cmdutils.DOMAIN)
                       @cmdutils.aitool
                       def process(command, channel, username, params, files, conn):
                           CALLS.append(params[0])
                           return {{'messages': [{{'text': {TABLE!r} + ' ' + params[0]}}]}}
                   """)}
            for name, extra in modules.items()})
        self.addCleanup(tree.close)
        service = matterbot_mcp.ToolService.load(str(tree.dir), {}, quota=self.quota())
        self.addCleanup(lambda: service.runner.executor.shutdown(wait=False, cancel_futures=True))
        return service

    def call(self, service, name, query):
        return asyncio.run(service.call(name, {'query': query}))

    def test_a_tool_over_its_limit_is_an_error_result_that_says_when_to_retry(self):
        service = self.service(limited="RATELIMIT = {'per_minute': 1}\nCACHE_SECONDS = 0\n")
        self.assertTrue(self.call(service, 'limited', 'a.example')[1])
        with self.assertLogs('MatterBot', level='WARNING'):
            text, ok = self.call(service, 'limited', 'b.example')
        self.assertFalse(ok)
        self.assertIn('Try again in 60 seconds.', text)

    def test_a_repeated_lookup_is_answered_from_the_cache(self):
        service = self.service(limited="RATELIMIT = {'per_minute': 1}\n")
        first, _ = self.call(service, 'limited', 'example.com')
        text, ok = self.call(service, 'limited', 'example.com')
        self.assertTrue(ok)
        self.assertEqual(text, first + '\n\n_(result from 1 seconds ago)_')

    def test_ioc_lookup_says_which_source_was_skipped_and_still_answers_from_the_rest(self):
        service = self.service(limited="RATELIMIT = {'per_minute': 1}\nCACHE_SECONDS = 0\n", free="")
        self.call(service, 'limited', 'a.example')
        with self.assertLogs('MatterBot', level='WARNING'):
            text, ok = self.call(service, 'ioc_lookup', 'b.example')
        self.assertTrue(ok)
        self.assertIn('### free\n| Field | Value |', text)
        self.assertIn('### limited\nThe `limited` lookup was not run: its limit of 1 calls per minute is used up.', text)


if __name__ == '__main__':
    unittest.main()
