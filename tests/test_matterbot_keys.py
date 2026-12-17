"""Tests for the MCP server's keys: matterbot_keys.py, the per-key budget in
matterbot_core.Quota, what a key can see and call in matterbot_mcp.ToolService,
and the HTTP transport that checks the key on every request.

Everything but the last class runs on the standard library.
"""

import ast
import asyncio
import importlib.util
import json
import logging
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import matterbot_core
import matterbot_seen  # noqa: E402
import matterbot_keys
import matterbot_mcp
from test_matterbot_core import CommandTree
from test_matterbot_mcp import FIXTURE
from test_matterbot_quota import TABLE, Clock

MATTERBOT = ROOT / 'matterbot.py'


class StoreCase(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='mbkeys-'))
        self.addCleanup(lambda: shutil.rmtree(self.dir, ignore_errors=True))
        self.clock = Clock()
        self.path = self.dir / 'state.db'
        self.store = matterbot_keys.KeyStore(self.path, clock=self.clock)

    def issue(self, name='soc-agent', modules=('crtsh', 'abuseipdb'), per_hour=60, per_day=500, **kwargs):
        return self.store.issue(name, modules, per_hour, per_day, **kwargs)


class KeyStoreTests(StoreCase):
    def test_an_issued_key_authenticates_and_carries_what_it_was_issued_with(self):
        token = self.issue(issued_by='admin')
        self.assertTrue(token.startswith('mbk_'))
        self.assertGreaterEqual(len(token), 40)
        key = self.store.authenticate(token)
        self.assertEqual(key.name, 'soc-agent')
        self.assertEqual(key.modules, frozenset({'crtsh', 'abuseipdb'}))
        self.assertEqual(key.limits, {'per_hour': 60, 'per_day': 500})
        self.assertEqual(key.issued_by, 'admin')
        self.assertEqual(self.store.get('soc-agent'), key)

    def test_the_key_itself_is_not_in_the_file(self):
        token = self.issue()
        raw = self.path.read_bytes()
        self.assertNotIn(token.encode(), raw)
        self.assertNotIn(token[4:].encode(), raw)
        self.assertIn(matterbot_keys.digest(token).encode(), raw)

    def test_two_keys_are_never_the_same(self):
        self.assertNotEqual(self.issue('a'), self.issue('b'))

    def test_what_is_not_a_key_is_refused(self):
        token = self.issue()
        for wrong in (None, '', 42, b'mbk_x', 'mbk_', token[:-1], token + 'x', token[4:],
                      matterbot_keys.digest(token), "mbk_' OR 1=1 --"):
            self.assertIsNone(self.store.authenticate(wrong), wrong)

    def test_a_revoked_key_stops_working_and_cannot_be_revoked_twice(self):
        token = self.issue()
        self.assertTrue(self.store.revoke('soc-agent'))
        self.assertIsNone(self.store.authenticate(token))
        self.assertIsNone(self.store.get('soc-agent'))
        self.assertFalse(self.store.revoke('soc-agent'))
        self.assertFalse(self.store.revoke('never-existed'))

    def test_a_key_expires(self):
        token = self.issue(expires_days=2)
        self.clock.tick(2 * 86400 - 1)
        self.assertIsNotNone(self.store.authenticate(token))
        self.clock.tick(2)
        self.assertIsNone(self.store.authenticate(token))
        self.assertEqual(self.store.list()[0].state(self.clock()), 'expired')

    def test_a_name_in_use_is_refused_until_the_key_is_revoked(self):
        old = self.issue()
        with self.assertRaises(matterbot_keys.KeyError_):
            self.issue()
        self.assertIsNotNone(self.store.authenticate(old))
        self.store.revoke('soc-agent')
        new = self.issue(modules=['crtsh'])
        self.assertIsNone(self.store.authenticate(old))
        self.assertEqual(self.store.authenticate(new).modules, frozenset({'crtsh'}))

    def test_bad_requests_are_refused(self):
        for kwargs in ({'name': 'Has Space'}, {'name': ''}, {'name': '../x'}, {'name': 'x' * 81}, {'name': 'user.alice'},
                       {'modules': []}, {'per_hour': 0}, {'per_day': -1}, {'per_hour': True},
                       {'per_day': '500'}, {'expires_days': -1}):
            with self.assertRaises(matterbot_keys.KeyError_, msg=kwargs):
                self.issue(**kwargs)
        self.assertEqual(self.store.list(), [])

    def test_a_store_that_cannot_be_read_accepts_no_key(self):
        token = self.issue()
        self.path.write_text('this is not sqlite ' * 100)
        with self.assertLogs('MatterBot', level='ERROR') as logs:
            self.assertIsNone(self.store.authenticate(token))
            self.assertIsNone(self.store.get('soc-agent'))
        self.assertIn('no key is accepted', logs.output[0])

    def test_a_row_whose_modules_cannot_be_read_grants_nothing(self):
        token = self.issue()
        db = sqlite3.connect(self.path)
        db.execute("UPDATE mcp_keys SET modules = 'not json'")
        db.commit()
        db.close()
        self.assertEqual(self.store.authenticate(token).modules, frozenset())

    def test_usage_is_counted_per_key_module_and_outcome(self):
        self.issue()
        for outcome in ('calls', 'calls', 'cached', 'refused'):
            self.store.record('soc-agent', 'crtsh', outcome)
        self.store.record('soc-agent', 'abuseipdb', 'calls')
        self.assertEqual(self.store.usage(), [('soc-agent', 'abuseipdb', 1, 0, 0), ('soc-agent', 'crtsh', 2, 1, 1)])
        self.assertEqual(self.store.usage('someone-else'), [])
        self.assertEqual(self.store.get('soc-agent').last_used, self.clock())
        self.clock.tick(8 * 86400)
        self.assertEqual(self.store.usage(days=7), [])
        with self.assertRaises(ValueError):
            self.store.record('soc-agent', 'crtsh', 'calls = calls + 100, cached')

    def test_it_shares_the_file_with_the_call_counters(self):
        quota = matterbot_core.Quota(self.path, clock=self.clock)
        token = self.issue()
        quota.acquire('crtsh', {'per_minute': 5})
        quota.cache_put('crtsh', 'example.com', 'result')
        self.assertIsNotNone(self.store.authenticate(token))
        self.assertEqual(quota.cache_get('crtsh', 'example.com', 900), ('result', 0))


class AdminCommandTests(StoreCase):
    KNOWN = {'crtsh', 'abuseipdb', 'virustotal'}

    def run_command(self, line, **kwargs):
        kwargs.setdefault('known', self.KNOWN)
        return matterbot_keys.admin_command(self.store, line.split(), actor='admin', **kwargs)

    def test_issue_shows_the_key_once_with_what_it_may_do(self):
        answer = self.run_command('issue SOC-Agent modules=virustotal,crtsh per_day=200 expires=30')
        token = re.search(r'`(mbk_[\w-]+)`', answer).group(1)
        key = self.store.authenticate(token)
        self.assertEqual((key.name, key.per_hour, key.per_day), ('soc-agent', 60, 200))
        self.assertEqual(key.modules, frozenset({'virustotal', 'crtsh'}))
        self.assertEqual(key.issued_by, 'admin')
        self.assertAlmostEqual(key.expires, self.clock() + 30 * 86400)
        self.assertIn('60 calls an hour, 200 a day, valid for 30 days', answer)
        self.assertIn('Authorization: Bearer', answer)
        self.assertNotIn(token, self.run_command('list'))

    def test_the_operators_defaults_apply_when_none_are_given(self):
        self.run_command('issue a modules=crtsh', defaults={'per_hour': 5, 'per_day': 9, 'expires_days': 7})
        key = self.store.get('a')
        self.assertEqual((key.per_hour, key.per_day), (5, 9))
        self.assertAlmostEqual(key.expires, self.clock() + 7 * 86400)
        self.run_command('issue b modules=crtsh', defaults={'per_hour': None})
        self.assertEqual(self.store.get('b').per_hour, 60)

    def test_a_key_cannot_be_issued_for_a_module_the_server_does_not_expose(self):
        answer = self.run_command('issue a modules=crtsh,watch,nosuch')
        self.assertIn('`nosuch`, `watch` cannot be exposed', answer)
        self.assertEqual(self.store.list(), [])

    def test_a_key_can_be_issued_for_a_group_instead_of_named_modules(self):
        answer = self.run_command('issue a modules=FREE,virustotal', paid=['virustotal', 'abuseipdb'])
        self.assertEqual(self.store.get('a').modules, frozenset({'free', 'virustotal'}))
        self.assertIn('`free` is a group, not a fixed list', answer)
        self.assertIn('`MCP.paid_modules`', answer)
        self.assertIn('Today the key can call: `crtsh`, `virustotal`.', answer)
        answer = self.run_command('issue b modules=all')
        self.assertIn('Today the key can call: `abuseipdb`, `crtsh`, `virustotal`.', answer)
        self.assertNotIn('paid_modules', answer)
        self.assertIn('Today the key can call: `nothing`.', self.run_command('issue c modules=paid'))
        self.assertNotIn('group', self.run_command('issue d modules=crtsh'))
        self.assertIn('| a | active | free, virustotal |', self.run_command('list'))

    def test_a_group_does_not_let_an_unknown_module_through(self):
        self.assertIn('`nosuch` cannot be exposed', self.run_command('issue a modules=free,nosuch'))
        self.assertEqual(self.store.list(), [])

    def test_a_malformed_issue_is_explained_and_issues_nothing(self):
        for line in ('issue', 'issue a', 'issue a b modules=crtsh', 'issue a modules=crtsh per_week=3',
                     'issue a modules=crtsh per_day=lots', 'issue a modules=crtsh per_day=0',
                     'issue a modules=', 'issue bad/name modules=crtsh'):
            answer = self.run_command(line)
            self.assertNotIn('mbk_', answer, line)
        self.assertEqual(self.store.list(), [])

    def test_list_revoke_and_usage(self):
        self.assertEqual(self.run_command('list'), 'No keys have been issued.')
        self.run_command('issue a modules=crtsh')
        self.run_command('issue b modules=crtsh,abuseipdb per_hour=5')
        listing = self.run_command('list')
        self.assertIn('| a | active | crtsh | 60 | 500 |', listing)
        self.assertIn('| b | active | abuseipdb, crtsh | 5 | 500 |', listing)
        self.assertIn('Key `a` is revoked', self.run_command('revoke A'))
        self.assertIn('| a | revoked |', self.run_command('list'))
        self.assertIn('no active key named `a`', self.run_command('revoke a'))
        self.assertIn('Which key?', self.run_command('revoke'))
        self.assertIn('No calls recorded', self.run_command('usage'))
        self.store.record('b', 'crtsh', 'calls')
        self.store.record('b', 'crtsh', 'cached')
        self.assertIn('| b | crtsh | 1 | 1 | 0 |', self.run_command('usage'))
        self.assertIn('| b | crtsh | 1 | 1 | 0 |', self.run_command('usage b days=1'))
        self.assertIn('No calls recorded for `a`', self.run_command('usage a'))

    def test_anything_else_gets_the_help(self):
        for line in ('', 'help', 'frobnicate'):
            self.assertEqual(self.run_command(line), matterbot_keys.USAGE)

    def test_a_broken_store_is_reported_without_its_details(self):
        self.path.write_text('this is not sqlite ' * 100)
        with self.assertLogs('MatterBot', level='ERROR'):
            answer = self.run_command('list')
        self.assertEqual(answer, 'The key store could not be read or written. The log has the details.')


class BotKeyTests(StoreCase):
    """The key of MatterBot's own AI analyst: the server does not record its lookups (#435)."""

    def run_command(self, line):
        return matterbot_keys.admin_command(self.store, line.split(), actor='admin', known={'crtsh'})

    def test_issued_with_bot_yes_and_shown_in_the_list(self):
        answer = self.run_command('issue ai-analyst modules=crtsh bot=yes')
        self.assertIn("It is the bot's key", answer)
        self.assertIs(self.store.get('ai-analyst').bot, True)
        self.assertIn('| ai-analyst (bot) | active |', self.run_command('list'))

    def test_any_other_key_is_not_the_bots(self):
        self.run_command('issue soc-agent modules=crtsh')
        self.run_command('issue ci modules=crtsh bot=no')
        self.assertIs(self.store.get('soc-agent').bot, False)
        self.assertIs(self.store.get('ci').bot, False)
        self.assertNotIn('(bot)', self.run_command('list'))

    def test_only_yes_or_no(self):
        self.assertEqual(self.run_command('issue ai-analyst modules=crtsh bot=maybe'), '`bot` is `yes` or `no`.')
        self.assertIsNone(self.store.get('ai-analyst'))

    def test_a_users_own_key_is_never_the_bots(self):
        with self.assertRaises(matterbot_keys.KeyError_):
            self.issue('user.alice', owner='uid-alice', bot=True)

    def test_a_key_from_before_the_flag_is_not_the_bots(self):
        db = sqlite3.connect(self.path)
        db.execute('CREATE TABLE mcp_keys (name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, modules TEXT NOT NULL, '
                   'per_hour INTEGER NOT NULL, per_day INTEGER NOT NULL, created REAL NOT NULL, '
                   'issued_by TEXT NOT NULL, expires REAL, revoked REAL, last_used REAL, owner TEXT, checked REAL)')
        db.execute("INSERT INTO mcp_keys VALUES ('old', ?, '[\"crtsh\"]', 60, 500, 1.0, 'admin', NULL, NULL, NULL, "
                   "NULL, NULL)", (matterbot_keys.digest('mbk_old'),))
        db.commit()
        db.close()
        self.assertIs(self.store.authenticate('mbk_old').bot, False)


class BudgetTests(StoreCase):
    def setUp(self):
        super().setUp()
        self.quota = matterbot_core.Quota(self.path, clock=self.clock)

    @staticmethod
    def budget(name='alice', share=1.0, **limits):
        return {'key': name, 'limits': limits or {'per_hour': 2}, 'share': share}

    def test_a_keys_budget_counts_its_calls_to_every_module_together(self):
        self.quota.acquire('crtsh', None, self.budget())
        self.quota.acquire('abuseipdb', None, self.budget())
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            self.quota.acquire('shodan', None, self.budget())
        self.assertEqual(refused.exception.scope, 'key')
        self.assertEqual(str(refused.exception),
                         'The `shodan` lookup was not run: the budget of key `alice`, 2 calls per hour, '
                         'is used up. Try again in 60 minutes.')
        # Someone else's key, and the people in the channel, are not affected.
        self.quota.acquire('shodan', None, self.budget('bob'))
        self.quota.acquire('shodan', None)
        self.clock.tick(3601)
        self.quota.acquire('shodan', None, self.budget())

    def test_both_windows_of_a_budget_hold(self):
        budget = self.budget(per_hour=2, per_day=3)
        for _ in range(2):
            self.quota.acquire('crtsh', None, budget)
        self.clock.tick(3601)
        self.quota.acquire('crtsh', None, budget)
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            self.quota.acquire('crtsh', None, budget)
        self.assertEqual(refused.exception.window, 'per_day')

    def test_a_call_the_module_limit_refused_is_not_taken_from_the_key(self):
        self.quota.acquire('crtsh', {'per_minute': 1})
        budget = self.budget(per_hour=1)
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            self.quota.acquire('crtsh', {'per_minute': 1}, budget)
        self.assertEqual(refused.exception.scope, 'module')
        self.quota.acquire('abuseipdb', None, budget)

    def test_a_call_the_budget_refused_is_not_taken_from_the_module(self):
        budget = self.budget(per_hour=1)
        self.quota.acquire('crtsh', {'per_minute': 2}, budget)
        with self.assertRaises(matterbot_core.QuotaExceeded):
            self.quota.acquire('crtsh', {'per_minute': 2}, budget)
        self.quota.acquire('crtsh', {'per_minute': 2})
        with self.assertRaises(matterbot_core.QuotaExceeded):
            self.quota.acquire('crtsh', {'per_minute': 2})

    def test_keys_together_get_only_their_share_of_a_modules_limit(self):
        limits = {'per_day': 10}
        for name in ('alice', 'bob', 'alice', 'bob', 'carol'):
            self.quota.acquire('vt', limits, self.budget(name, share=0.5, per_hour=100))
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            self.quota.acquire('vt', limits, self.budget('dave', share=0.5, per_hour=100))
        self.assertEqual(refused.exception.scope, 'share')
        self.assertIn('MCP clients may use 5 of its calls per day between them', str(refused.exception))
        # The other half is still there for commands typed in Mattermost...
        for _ in range(5):
            self.quota.acquire('vt', limits)
        # ...and then the module's own limit is what says no.
        with self.assertRaises(matterbot_core.QuotaExceeded) as refused:
            self.quota.acquire('vt', limits)
        self.assertEqual(refused.exception.scope, 'module')

    def test_the_share_never_rounds_down_to_nothing_and_does_not_touch_unlimited_modules(self):
        self.quota.acquire('vt', {'per_minute': 1}, self.budget(share=0.1, per_hour=100))
        for _ in range(20):
            self.quota.acquire('free', None, self.budget(share=0.1, per_hour=100))

    def test_a_cached_answer_is_not_taken_from_the_budget(self):
        calls = []

        def process(command, channame, username, params, files, conn):
            calls.append(params)
            return {'messages': [{'text': TABLE}]}

        runner = matterbot_core.CommandRunner(workers=2, timeout=5, quota=self.quota, commands={'mod': {}})
        self.addCleanup(lambda: runner.executor.shutdown(wait=False, cancel_futures=True))

        def lookup(query):
            return asyncio.run(runner.run_outcome('mod', process, '@mod', 'mcp', 'key:alice', [query],
                                                  origin='mcp', budget=self.budget(per_hour=1)))

        self.assertEqual(lookup('example.com')[1], 'ok')
        for _ in range(3):
            self.assertEqual(lookup('example.com')[1], 'cached')
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            text, status = lookup('example.org')
        self.assertEqual(status, 'limited')
        self.assertIn('the budget of key `alice`', text)
        self.assertIn('key limit per hour', logs.output[0])
        self.assertEqual(len(calls), 1)


class ServiceCase(StoreCase):
    """A ToolService over the fixture modules, with keys from the store."""

    def service(self, **config):
        tree = CommandTree(dict(FIXTURE))
        self.addCleanup(tree.close)
        quota = matterbot_core.Quota(self.path, clock=self.clock)
        service = matterbot_mcp.ToolService.load(str(tree.dir), config, quota=quota, keys=self.store)
        self.addCleanup(lambda: service.runner.executor.shutdown(wait=False, cancel_futures=True))
        return service

    def key(self, name='alice', modules=('domains',), **kwargs):
        return self.store.authenticate(self.issue(name, modules, **kwargs))

    def call(self, service, name, query, key):
        return asyncio.run(service.call(name, {'query': query}, key))


class ServiceTests(ServiceCase):
    def test_a_key_sees_only_its_own_modules(self):
        service = self.service()
        names = [tool['name'] for tool in service.tool_definitions(self.key())]
        self.assertEqual(names, ['domains', 'ioc_lookup', 'list_modules'])
        listing = service.list_modules(self.key('bob', ['addresses']))
        self.assertIn('| addresses |', listing)
        self.assertNotIn('| domains |', listing)
        # Without a key (stdio) nothing changes.
        self.assertIn('addresses', [tool['name'] for tool in service.tool_definitions()])

    def test_a_key_cannot_call_a_module_it_was_not_issued_for(self):
        service = self.service()
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            text, ok = self.call(service, 'addresses', '8.8.8.8', self.key())
        self.assertFalse(ok)
        self.assertEqual(text, 'There is no `addresses` tool available.')
        self.assertIn("caller=key:alice reason=not-a-tool", logs.output[0])

    def test_a_key_cannot_widen_what_the_operator_exposes(self):
        service = self.service(blocked_modules=['domains'])
        key = self.key(modules=['domains', 'watch', 'plain'])
        self.assertEqual([tool['name'] for tool in service.tool_definitions(key)], ['ioc_lookup', 'list_modules'])
        for name in ('domains', 'watch', 'plain'):
            with self.assertLogs('MatterBot', level='WARNING'):
                self.assertFalse(self.call(service, name, 'example.com', key)[1], name)

    def names(self, service, key):
        return [tool['name'] for tool in service.tool_definitions(key)][:-2]

    def test_a_group_key_follows_what_the_server_exposes_and_what_is_paid(self):
        service = self.service(blocked_modules=['boom', 'big'], paid_modules=['domains', 'big'])
        self.assertEqual(self.names(service, self.key('all', ['all'])), ['addresses', 'domains', 'leaky', 'silent'])
        self.assertEqual(self.names(service, self.key('free', ['free'])), ['addresses', 'leaky', 'silent'])
        self.assertEqual(self.names(service, self.key('paid', ['paid'])), ['domains'])
        self.assertEqual(self.names(service, self.key('mix', ['paid', 'silent'])), ['domains', 'silent'])
        # The same keys, after the operator changed the list: nothing was fixed at issue time.
        service = self.service(blocked_modules=['boom', 'big'], paid_modules=['addresses'])
        self.assertEqual(self.names(service, self.store.get('free')), ['domains', 'leaky', 'silent'])
        self.assertEqual(self.names(service, self.store.get('paid')), ['addresses'])
        with self.assertLogs('MatterBot', level='WARNING'):
            self.assertFalse(self.call(service, 'addresses', '8.8.8.8', self.store.get('free'))[1])
        self.assertTrue(self.call(service, 'addresses', '8.8.8.8', self.store.get('paid'))[1])

    def test_a_group_key_cannot_widen_what_the_operator_exposes(self):
        service = self.service(modules=['domains'])
        key = self.key(modules=['all'])
        self.assertEqual(self.names(service, key), ['domains'])
        for name in ('addresses', 'watch', 'plain', 'all', 'free', 'paid'):
            with self.assertLogs('MatterBot', level='WARNING'):
                self.assertFalse(self.call(service, name, 'example.com', key)[1], name)

    def test_on_a_key_a_groups_word_is_the_group_also_if_a_module_has_that_name(self):
        self.assertFalse(matterbot_keys.allows({'free'}, 'free', paid={'free'}))
        self.assertTrue(matterbot_keys.allows({'paid'}, 'free', paid={'free'}))
        self.assertTrue(matterbot_keys.allows({'free'}, 'free'))
        self.assertTrue(matterbot_keys.allows({'all'}, 'paid'))
        self.assertFalse(matterbot_keys.allows({'crtsh'}, 'abuseipdb'))
        self.assertFalse(matterbot_keys.allows(frozenset(), 'crtsh'))

    def test_a_paid_module_that_does_not_exist_is_reported(self):
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            self.service(paid_modules=['domians'])
        self.assertTrue(any('MCP.paid_modules names no module' in line and 'domians' in line
                            for line in logs.output), logs.output)

    def test_ioc_lookup_asks_only_the_keys_modules(self):
        service = self.service()
        text, ok = self.call(service, 'ioc_lookup', 'example.com', self.key(modules=['domains']))
        self.assertTrue(ok)
        self.assertIn('from 1 source(s)', text)
        self.assertIn('### domains', text)
        self.assertNotIn('### leaky', text)

    def test_the_module_and_the_log_are_told_which_key_called(self):
        service = self.service()
        with self.assertLogs('MatterBot', level='INFO') as logs:
            text, _ok = self.call(service, 'domains', 'example.com', self.key())
        self.assertIn('as key:alice in mcp', text)
        self.assertTrue(any('arg=example.com caller=key:alice' in line for line in logs.output))

    def test_the_budget_is_enforced_and_the_refusal_is_an_error_result(self):
        service = self.service()
        key = self.key(modules=['domains', 'addresses'], per_hour=2)
        self.assertTrue(self.call(service, 'domains', 'a.example', key)[1])
        self.assertTrue(self.call(service, 'addresses', '8.8.8.8', key)[1])
        with self.assertLogs('MatterBot', level='WARNING'):
            text, ok = self.call(service, 'domains', 'b.example', key)
        self.assertFalse(ok)
        self.assertIn('the budget of key `alice`, 2 calls per hour, is used up', text)

    def test_usage_records_calls_cache_hits_and_refusals(self):
        service = self.service()
        key = self.key(modules=['big', 'domains'], per_hour=2)
        self.call(service, 'big', 'example.com', key)          # runs; long enough to be cached
        self.call(service, 'big', 'example.com', key)          # cached
        self.call(service, 'domains', 'example.com', key)      # runs
        with self.assertLogs('MatterBot', level='WARNING'):
            self.call(service, 'domains', 'example.org', key)  # over budget
            self.call(service, 'domains', 'not an indicator', key)
            self.call(service, 'made-up-' + 'x' * 50, 'example.com', key)
        self.assertEqual(self.store.usage('alice'), [
            ('alice', '-', 0, 0, 1), ('alice', 'big', 1, 1, 0), ('alice', 'domains', 1, 0, 2)])

    def test_the_configured_share_reaches_the_counter(self):
        self.assertEqual(self.service().share, 0.5)
        self.assertEqual(self.service(quota_share=1).share, 1.0)

    def test_modules_a_key_can_be_issued_for_are_found_without_importing_any(self):
        tree = CommandTree(dict(FIXTURE))
        self.addCleanup(tree.close)
        names = matterbot_mcp.exposable(str(tree.dir), {'blocked_modules': ['boom']})
        self.assertEqual(names, {'addresses', 'big', 'domains', 'leaky', 'silent'})
        self.assertEqual(matterbot_mcp.key_defaults({'key_per_day': 9}),
                         {'per_hour': None, 'per_day': 9, 'expires_days': None})


def _method(name):
    tree = ast.parse(MATTERBOT.read_text())
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(MATTERBOT.read_text(), node)
    raise AssertionError(name)


class SeenTests(ServiceCase):
    """The server records each lookup a key makes (#435)."""

    def setUp(self):
        super().setUp()
        self.seen = matterbot_seen.Seen(self.path, clock=self.clock, require_marker=True)
        matterbot_seen.Seen(self.path, clock=self.clock).mark()

    def service(self, **config):
        service = super().service(**config)
        service.seen = self.seen
        return service

    def records(self, value):
        return [(r['command'], r['origin'], r['key'], r['channel'], r['modules']) for r in self.seen.lookups(value)]

    def test_one_record_per_call_with_its_modules(self):
        service, key = self.service(), self.key(modules=['domains', 'silent'])
        self.call(service, 'domains', 'Example[.]com', key)
        self.call(service, 'ioc_lookup', 'example.com', key)
        self.assertEqual(self.records('example.com'), [
            ('ioc_lookup', 'mcp', 'alice', None, {'domains': 'ok', 'silent': 'empty'}),
            ('domains', 'mcp', 'alice', None, {'domains': 'ok'}),
        ])

    def test_not_the_bots_key_nor_a_call_without_a_key(self):
        service = self.service()
        self.assertTrue(self.call(service, 'domains', 'example.com', self.key('ai-analyst', bot=True))[1])
        self.assertTrue(asyncio.run(service.call('domains', {'query': 'example.com'}))[1])
        self.assertEqual(self.records('example.com'), [])

    def test_a_refused_call_is_no_lookup(self):
        service = self.service()
        with self.assertLogs('MatterBot', level='WARNING'):
            self.call(service, 'addresses', '8.8.8.8', self.key())
            self.call(service, 'domains', 'not an indicator', self.key('bob'))
        self.assertEqual(self.records('8.8.8.8'), [])

    def test_nothing_in_a_file_the_bot_never_marked(self):
        db = sqlite3.connect(self.path)
        db.execute('DELETE FROM seen_marker')
        db.commit()
        db.close()
        with self.assertLogs('MatterBot', level='WARNING') as logs:
            self.call(self.service(), 'domains', 'example.com', self.key())
        self.assertIn('has never marked this file', logs.output[-1])
        self.assertEqual(self.records('example.com'), [])


class SeenBeforeTests(ServiceCase):
    """`seen_before`: the lookups a key may see, over MCP (#435 part 2)."""

    def setUp(self):
        super().setUp()
        self.seen = matterbot_seen.Seen(self.path, clock=self.clock, require_marker=True)
        self.bot_side = matterbot_seen.Seen(self.path, clock=self.clock)
        self.bot_side.mark(permalink='https://chat.example/team/pl/')
        self.bot_side.record('185.196.9.74', 'ip', '@ioc', 'command', {'virustotal': 'ok', 'lolbas': 'empty'},
                             channel='chan-soc', post='a' * 26, user='uid-carol', name='carol')
        self.bot_side.record('185.196.9.74', 'ip', '@ioc', 'command', {'virustotal': 'ok'},
                             channel='chan-private', post='b' * 26)
        self.bot_side.record('185.196.9.74', 'ip', 'ioc_lookup', 'mcp', {'virustotal': 'ok'}, key='soc-agent')

    def service(self, **config):
        service = super().service(**config)
        service.seen = self.seen
        return service

    def own(self, channels=None):
        token = self.store.issue('user.alice', ['domains'], 60, 500, issued_by='self-service', owner='uid-alice')
        if channels is not None:
            self.store.refresh('uid-alice', ['domains'], channels)
        return self.store.authenticate(token)

    def ask(self, key, query='185.196.9[.]74', service=None):
        return self.call(service or self.service(), 'seen_before', query, key)

    def test_offered_only_with_a_key_and_in_a_file_the_bot_marked(self):
        service = self.service()
        offered = lambda key: 'seen_before' in [t['name'] for t in service.tool_definitions(key)]   # noqa: E731
        self.assertTrue(offered(self.key()))
        self.assertFalse(offered(None))
        service.seen = None
        self.assertFalse(offered(self.key('bob')))
        service.seen = self.seen
        db = sqlite3.connect(self.path)
        db.execute('DELETE FROM seen_marker')
        db.commit()
        db.close()
        self.assertFalse(offered(self.key('carol')))
        with self.assertLogs('MatterBot', level='WARNING'):
            text, ok = self.ask(self.key('dave'), service=service)
        self.assertEqual((text, ok), ('There is no `seen_before` tool available.', False))

    def test_an_admin_key_sees_its_own_mcp_lookups_and_no_channel(self):
        text, ok = self.ask(self.key('soc-agent'))
        self.assertTrue(ok)
        self.assertIn('was looked up 1 time(s) in the lookups this key may see', text)
        self.assertIn('ioc_lookup (key soc-agent)', text)
        self.assertNotIn('SOC', text)
        self.assertIn('Nobody looked up `185.196.9.74`', self.ask(self.key('other-agent'))[0])

    def test_a_users_own_key_sees_the_channels_matterbot_wrote_for_it(self):
        text, _ = self.ask(self.own({'chan-soc': 'SOC'}))
        self.assertIn('looked up 1 time(s)', text)
        self.assertIn('| `SOC` |', text)
        self.assertIn('[open](https://chat.example/team/pl/aaaaaaaaaaaaaaaaaaaaaaaaaa)', text)
        self.assertNotIn('bbbbbbbbbb', text)
        # Not re-checked in time: no channel.
        self.clock.tick(901)
        self.assertIn('Nobody looked up', self.ask(self.store.get('user.alice'))[0])

    def test_with_naming_on_every_mcp_lookup_and_who(self):
        self.seen.names = self.bot_side.names = True
        self.bot_side.record('185.196.9.74', 'ip', '@ioc', 'command', {}, channel='chan-soc', user='uid-carol',
                             name='carol')
        text, _ = self.ask(self.own({'chan-soc': 'SOC'}))
        self.assertIn('ioc_lookup (key soc-agent)', text)
        self.assertIn('| `carol` |', text)

    def test_the_server_keeps_the_name_of_a_users_own_key(self):
        self.seen.names = True
        key = self.own()
        self.call(self.service(), 'domains', 'example.com', key)
        self.assertEqual([(r['key'], r['user'], r['name']) for r in self.seen.lookups('example.com')],
                         [('user.alice', 'uid-alice', 'alice')])

    def test_it_is_no_lookup_and_asks_no_source(self):
        service = self.service()
        self.ask(self.key(), service=service)
        self.assertEqual(len(self.seen.lookups('185.196.9.74')), 3)
        self.assertEqual(self.store.usage('alice')[0][1:3], ('seen_before', 1))

    def test_one_indicator_only(self):
        with self.assertLogs('MatterBot', level='WARNING'):
            text, ok = self.ask(self.key(), query='not an indicator')
        self.assertFalse(ok)
        self.assertIn('without spaces', text)


class BotWiringTests(unittest.TestCase):
    """matterbot.py cannot be imported without its dependencies, so its part is
    read from the source: who may run `@mcp`, and where."""

    def test_only_admins_and_only_in_a_direct_message(self):
        source = _method('mcp_message')
        direct, own, admin, work = (source.index(text) for text in (
            "if chaninfo['type'] != 'D'", "elif params and params[0].lower() == 'key':",
            'elif not self.isadmin(userid)', 'matterbot_keys.admin_command('))
        # Nothing is answered in a channel; everything but `key` needs an admin.
        self.assertLess(direct, own)
        self.assertLess(own, admin)
        self.assertLess(admin, work)
        # One answer is sent, whichever branch was taken.
        self.assertEqual(source.count('self.send_message('), 1)

    def test_help_covers_the_key_commands(self):
        # `@mcp` is no module, so the module loop in help_message() never finds
        # it: it has to be listed, and its help answered, by lines of their own.
        source = ast.unparse(ast.parse(_method('help_message')))
        self.assertIn('mcp=MCP_COMMANDS[1] if mcp_help else None', source)
        self.assertIn('if set(params) & set(MCP_COMMANDS):', source)
        self.assertIn('mcp_help))', source)
        self.assertEqual(source.count('self._mcp_help(userid, chaninfo)'), 1)
        helper = ast.unparse(ast.parse(_method('_mcp_help')))
        self.assertIn("matterbot_keys.help_text(chaninfo['type'] == 'D', bool(self._runner.quota), "
                      "self.isadmin(userid), bool(options.MCP.get('self_service')))", helper)

    def test_the_help_is_only_for_who_can_use_the_command_and_where(self):
        text = matterbot_keys.help_text
        admin = text(True, True, True, False)
        self.assertIn(matterbot_keys.USAGE, admin)
        self.assertNotIn(matterbot_keys.SELF_USAGE, admin)
        self.assertIn('in a direct message', admin)
        user = text(True, True, False, True)
        self.assertIn(matterbot_keys.SELF_USAGE, user)
        self.assertNotIn(matterbot_keys.USAGE, user)
        both = text(True, True, True, True)
        self.assertIn(matterbot_keys.USAGE, both)
        self.assertIn(matterbot_keys.SELF_USAGE, both)
        # Not for someone who may do nothing with it, not in a channel, not with the state file off.
        for args in ((True, True, False, False), (False, True, True, True), (True, False, True, True)):
            self.assertEqual(text(*args), '', args)

    def test_a_user_gets_a_key_only_if_self_service_is_on(self):
        source = _method('mcp_message')
        self.assertIn("self_service = bool(options.MCP.get('self_service'))", source)
        self.assertLess(source.index('if not self_service:'), source.index('matterbot_keys.self_command('))
        # The modules come from the channels, never from what the user typed.
        self.assertIn('self._mcp_grants([userid])[userid]', source)
        init = _method('__init__')
        self.assertLess(init.index("if options.MCP.get('self_service') and self._runner.quota:"),
                        init.index('target=self._mcp_sync_forever'))

    def test_a_failed_check_writes_nothing(self):
        source = _method('_mcp_sync_forever')
        self.assertLess(source.index('self._mcp_grants(owners)'),
                        source.index('store.refresh(userid, modules, channels.get(userid, {}))'))
        self.assertIn('except Exception:', source)

    def test_the_command_is_only_recognised_as_the_first_word(self):
        source = _method('handle_post')
        self.assertIn('idx == 0 and word.lower() in MCP_COMMANDS', source)
        self.assertLess(source.index('elif command in MCP_COMMANDS:'), source.index('elif self.ai and command'))
        self.assertIn("MCP_COMMANDS = ('!mcp', '@mcp')", MATTERBOT.read_text())

    def test_no_command_module_claims_the_name(self):
        self.assertFalse((ROOT / 'commands' / 'mcp').exists())
        for defaults in (ROOT / 'commands').glob('*/defaults.py'):
            self.assertNotRegex(defaults.read_text(encoding='utf-8', errors='replace'), r"""['"][!@]mcp['"]""")

    def test_packaging_and_config(self):
        self.assertIn('"matterbot_keys"', (ROOT / 'pyproject.toml').read_text())
        tree = ast.parse((ROOT / 'matterbot_keys.py').read_text())
        imported = {alias.name.split('.')[0] for node in tree.body if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split('.')[0] for node in tree.body if isinstance(node, ast.ImportFrom)}
        self.assertLessEqual(imported, set(sys.stdlib_module_names))


class SelfServiceStoreTests(StoreCase):
    def own(self, owner='uid-alice', username='alice', modules=('crtsh',), **kwargs):
        return self.store.issue('user.' + username, modules, 60, 500, issued_by='self-service',
                                owner=owner, **kwargs)

    def test_a_users_own_key_works_and_records_whose_it_is(self):
        key = self.store.authenticate(self.own())
        self.assertEqual((key.name, key.owner, key.modules), ('user.alice', 'uid-alice', frozenset({'crtsh'})))
        self.assertEqual(key.checked, self.clock())
        self.assertEqual(self.store.owners(), ['uid-alice'])

    def test_a_users_own_key_never_holds_a_group(self):
        with self.assertRaises(matterbot_keys.KeyError_):
            self.own(modules=['all'])
        self.own()
        self.store.refresh('uid-alice', ['crtsh', 'all', 'free', 'paid'])
        self.assertEqual(self.store.owned('uid-alice').modules, frozenset({'crtsh'}))

    def test_the_two_kinds_of_name_cannot_be_mixed_up(self):
        with self.assertRaises(matterbot_keys.KeyError_):
            self.store.issue('user.alice', ['crtsh'], 60, 500)                      # an admin key
        with self.assertRaises(matterbot_keys.KeyError_):
            self.store.issue('alice', ['crtsh'], 60, 500, owner='uid-alice')         # a self-service key
        self.assertIn('are for the keys people request themselves',
                      matterbot_keys.admin_command(self.store, 'issue user.alice modules=crtsh'.split()))
        self.assertEqual(self.store.list(), [])

    def test_asking_again_replaces_the_key_also_after_a_rename(self):
        old = self.own()
        new = self.own(username='alice.b')
        self.assertIsNone(self.store.authenticate(old))
        self.assertEqual(self.store.authenticate(new).name, 'user.alice.b')
        self.assertEqual(len(self.store.list()), 1)

    def test_one_user_cannot_take_over_anothers_active_name(self):
        token = self.own()
        with self.assertRaises(matterbot_keys.KeyError_):
            self.own(owner='uid-mallory')
        self.assertEqual(self.store.authenticate(token).owner, 'uid-alice')

    def test_a_key_nobody_re_checked_opens_nothing(self):
        token = self.own(modules=['crtsh', 'abuseipdb'])
        self.clock.tick(900)
        self.assertEqual(len(self.store.authenticate(token).modules), 2)
        self.clock.tick(1)
        stale = self.store.authenticate(token)
        self.assertEqual((stale.name, stale.modules), ('user.alice', frozenset()))
        self.assertEqual(self.store.get('user.alice').modules, frozenset())
        # MatterBot checks again: the key opens what the user may use NOW.
        self.assertTrue(self.store.refresh('uid-alice', ['crtsh']))
        self.assertEqual(self.store.authenticate(token).modules, frozenset({'crtsh'}))
        self.assertTrue(self.store.refresh('uid-alice', []))
        self.assertEqual(self.store.authenticate(token).modules, frozenset())

    def test_the_channels_of_a_users_own_key(self):
        token = self.own()
        self.assertEqual(self.store.authenticate(token).channels, {})
        self.assertTrue(self.store.refresh('uid-alice', ['crtsh'], {'chan-soc': 'SOC', 'chan-dm': 'direct message'}))
        self.assertEqual(self.store.authenticate(token).channels, {'chan-soc': 'SOC', 'chan-dm': 'direct message'})
        # Without channels, those kept stay; an empty set removes them.
        self.store.refresh('uid-alice', ['crtsh'])
        self.assertEqual(self.store.authenticate(token).channels, {'chan-soc': 'SOC', 'chan-dm': 'direct message'})
        self.store.refresh('uid-alice', ['crtsh'], {})
        self.assertEqual(self.store.authenticate(token).channels, {})

    def test_a_key_nobody_re_checked_sees_no_channel(self):
        token = self.own()
        self.store.refresh('uid-alice', ['crtsh'], {'chan-soc': 'SOC'})
        self.clock.tick(901)
        self.assertEqual(self.store.authenticate(token).channels, {})

    def test_only_a_users_own_key_has_channels(self):
        token = self.issue('soc-agent')
        db = sqlite3.connect(self.path)
        db.execute('''UPDATE mcp_keys SET channels = '{"chan-soc": "SOC"}' ''')
        db.commit()
        db.close()
        self.assertEqual(self.store.authenticate(token).channels, {})

    def test_channels_that_cannot_be_read_open_nothing(self):
        token = self.own()
        for stored in ('not json', '["chan-soc"]', 'null'):
            db = sqlite3.connect(self.path)
            db.execute('UPDATE mcp_keys SET channels = ?', (stored,))
            db.commit()
            db.close()
            self.assertEqual(self.store.authenticate(token).channels, {}, stored)

    def test_a_check_dated_in_the_future_is_not_trusted(self):
        token = self.own()
        self.clock.tick(-3600)
        self.assertEqual(self.store.authenticate(token).modules, frozenset())

    def test_an_admin_key_does_not_go_stale(self):
        token = self.issue()
        self.clock.tick(30 * 86400)
        self.assertEqual(len(self.store.authenticate(token).modules), 2)

    def test_revoked_and_expired_keys_are_not_re_checked(self):
        self.own()
        self.own(owner='uid-bob', username='bob', expires_days=1)
        self.assertEqual(sorted(self.store.owners()), ['uid-alice', 'uid-bob'])
        self.assertTrue(self.store.revoke_owner('uid-alice'))
        self.assertFalse(self.store.revoke_owner('uid-alice'))
        self.assertFalse(self.store.refresh('uid-alice', ['crtsh']))
        self.clock.tick(86401)
        self.assertEqual(self.store.owners(), [])
        self.assertFalse(self.store.refresh('uid-nobody', ['crtsh']))

    def test_a_state_file_from_before_self_service_still_works(self):
        db = sqlite3.connect(self.path)
        db.execute('CREATE TABLE mcp_keys (name TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, modules TEXT NOT NULL, '
                   'per_hour INTEGER NOT NULL, per_day INTEGER NOT NULL, created REAL NOT NULL, '
                   'issued_by TEXT NOT NULL, expires REAL, revoked REAL, last_used REAL)')
        db.execute("INSERT INTO mcp_keys VALUES ('old', ?, '[\"crtsh\"]', 60, 500, 1.0, 'admin', NULL, NULL, NULL)",
                   (matterbot_keys.digest('mbk_old'),))
        db.commit()
        db.close()
        key = self.store.authenticate('mbk_old')
        self.assertEqual((key.name, key.owner, key.modules), ('old', None, frozenset({'crtsh'})))
        self.assertIsNotNone(self.store.authenticate(self.own()))

    def test_which_modules_a_user_gets(self):
        bindings = {'crtsh': ['soc'], 'abuseipdb': ['soc', 'ir'], 'ipinfo': ['any'], 'shodan': ['management'],
                    'unbound': []}
        members = {'soc': {'uid-alice'}, 'ir': {'uid-bob'}, 'management': set()}
        grant = matterbot_keys.granted_modules
        self.assertEqual(grant('uid-alice', bindings, members), ['abuseipdb', 'crtsh', 'ipinfo'])
        self.assertEqual(grant('uid-bob', bindings, members), ['abuseipdb', 'ipinfo'])
        self.assertEqual(grant('uid-carol', bindings, members), ['ipinfo'])
        # A channel whose members could not be fetched grants nothing.
        self.assertEqual(grant('uid-alice', {'crtsh': ['soc']}, {}), [])


class SelfCommandTests(StoreCase):
    def run_command(self, line='', modules=('abuseipdb', 'crtsh'), owner='uid-alice', username='Alice', **kwargs):
        return matterbot_keys.self_command(self.store, line.split(), owner, username, list(modules), **kwargs)

    def test_a_user_gets_a_key_for_exactly_the_modules_they_may_use(self):
        answer = self.run_command()
        key = self.store.authenticate(re.search(r'`(mbk_[\w-]+)`', answer).group(1))
        self.assertEqual((key.name, key.owner, key.issued_by), ('user.alice', 'uid-alice', 'self-service'))
        self.assertEqual(key.modules, frozenset({'abuseipdb', 'crtsh'}))
        self.assertEqual((key.per_hour, key.per_day, key.expires), (60, 500, None))
        self.assertIn('It can call `abuseipdb`, `crtsh` now.', answer)

    def test_the_user_cannot_choose_modules_budget_or_name(self):
        for line in ('issue modules=shodan', 'modules=shodan', 'issue per_day=100000', 'issue bob'):
            self.assertEqual(self.run_command(line), matterbot_keys.SELF_USAGE, line)
        self.assertEqual(self.store.list(), [])

    def test_the_operators_defaults_set_budget_and_lifetime(self):
        self.run_command(defaults={'per_hour': 5, 'per_day': 20, 'expires_days': 30})
        key = self.store.owned('uid-alice')
        self.assertEqual((key.per_hour, key.per_day), (5, 20))
        self.assertAlmostEqual(key.expires, self.clock() + 30 * 86400)

    def test_someone_in_no_bound_channel_gets_no_key(self):
        self.assertIn('you are not in a channel', self.run_command(modules=[]))
        self.assertEqual(self.store.list(), [])

    def test_status_and_revoke_touch_only_ones_own_key(self):
        self.assertIn('You have no MCP key', self.run_command('status'))
        self.assertEqual(self.run_command('revoke'), 'You have no active MCP key.')
        mine = re.search(r'`(mbk_[\w-]+)`', self.run_command()).group(1)
        theirs = re.search(r'`(mbk_[\w-]+)`', self.run_command(owner='uid-bob', username='bob')).group(1)
        self.assertIn('Your key `user.alice` is active. Modules as last checked', self.run_command('status'))
        self.assertNotIn('mbk_', self.run_command('status'))
        self.assertIn('is revoked', self.run_command('revoke'))
        self.assertIsNone(self.store.authenticate(mine))
        self.assertIsNotNone(self.store.authenticate(theirs))
        self.assertIn('is revoked', self.run_command('status'))

    def test_an_admin_sees_and_can_revoke_a_users_key(self):
        token = re.search(r'`(mbk_[\w-]+)`', self.run_command()).group(1)
        self.assertIn('| user.alice | active | abuseipdb, crtsh |',
                      matterbot_keys.admin_command(self.store, ['list']))
        matterbot_keys.admin_command(self.store, ['revoke', 'user.alice'])
        self.assertIsNone(self.store.authenticate(token))


class Namespace(dict):
    __getattr__ = dict.__getitem__


class StandInCase(unittest.TestCase):
    """Methods of MattermostManager, run for real against a stand-in for
    Mattermost. matterbot.py cannot be imported here, so they are taken from
    its source."""

    def setUp(self):
        self.tree = CommandTree(dict(FIXTURE))
        self.addCleanup(self.tree.close)
        options = Namespace(Modules={'commanddir': str(self.tree.dir)}, MCP={'blocked_modules': ['leaky']})
        scope = {'options': options, 'matterbot_keys': matterbot_keys}
        exec(textwrap.dedent(_method('_mcp_grants')), scope)
        exec(textwrap.dedent(_method('_channel_members')), scope)
        self.grants = scope['_mcp_grants']
        self.asked = []
        channels = {'soc': ['uid-%d' % n for n in range(450)] + ['uid-alice'], 'ir': ['uid-bob', 'uid-gone']}
        users = {'uid-alice': 0, 'uid-bob': 0, 'uid-gone': 1700000000000, 'uid-carol': 0}
        test = self

        class Channels(object):
            def get_channel_members(self, chanid, params):
                test.asked.append((chanid, params['page']))
                start = params['page'] * params['per_page']
                return [{'user_id': uid} for uid in channels[chanid][start:start + params['per_page']]]

        class Users(object):
            def get_user(self, userid):
                return {'id': userid, 'delete_at': users[userid]}

        self.bot = Namespace(
            commands={'domains': {'chans': ['soc']}, 'addresses': {'chans': ['ir', 'nosuch']},
                      'big': {'chans': ['any']}, 'leaky': {'chans': ['soc']}, 'silent': {'chans': []},
                      'plain': {'chans': ['soc']}},
            channame_to_chanid=lambda name: name if name in channels else None,
            mmDriver=Namespace(channels=Channels(), users=Users()))
        self.bot['_channel_members'] = lambda chanid: scope['_channel_members'](self.bot, chanid)


class GrantLookupTests(StandInCase):
    """_mcp_grants: the modules of each person's own key."""

    def test_each_user_gets_the_modules_of_the_channels_they_are_in(self):
        grants = self.grants(self.bot, ['uid-alice', 'uid-bob', 'uid-carol', 'uid-gone'])
        self.assertEqual(grants['uid-alice'], ['big', 'domains'])     # the 451st member of `soc`
        self.assertEqual(grants['uid-bob'], ['addresses', 'big'])
        self.assertEqual(grants['uid-carol'], ['big'])                # in no channel: only `any`
        self.assertEqual(grants['uid-gone'], [])                      # deactivated: nothing, not even `any`
        # Modules the MCP server does not expose are never granted: `leaky` is
        # blocked, `plain` is not marked for it.
        self.assertNotIn('leaky', grants['uid-alice'])
        self.assertNotIn('plain', grants['uid-alice'])

    def test_every_channel_is_fetched_once_however_many_users_are_asked_about(self):
        self.grants(self.bot, ['uid-alice', 'uid-bob', 'uid-carol'])
        self.assertEqual(sorted(self.asked), [('ir', 0), ('ir', 1), ('soc', 0), ('soc', 1), ('soc', 2), ('soc', 3)])

    def test_an_error_from_mattermost_is_raised_not_read_as_no_access_or_as_access(self):
        def broken(chanid, params):
            raise RuntimeError('mattermost is down')
        self.bot.mmDriver.channels.get_channel_members = broken
        with self.assertRaises(RuntimeError):
            self.grants(self.bot, ['uid-alice'])


class SeenAccessTests(StandInCase):
    """_seen_access: the channels whose lookups each person's own key may see (#435 part 2)."""

    def setUp(self):
        super().setUp()
        scope = {'matterbot_seen': matterbot_seen, 'log': logging.getLogger('MatterBot')}
        exec(textwrap.dedent(_method('_seen_access')), scope)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.seen = matterbot_seen.Seen(Path(tmp.name) / 'state.db')
        for channel in ('soc', 'ir', 'left'):
            self.seen.record('1.2.3.4', 'ip', '@ioc', 'command', {}, channel=channel)
        self.bot['_seen'] = self.seen
        self.bot['_seen_channel_name'] = {'soc': 'SOC', 'ir': 'Incident'}.get
        self.access = lambda userids: scope['_seen_access'](self.bot, userids)

    def test_each_active_user_the_channels_they_are_in(self):
        real = self.bot.mmDriver.channels.get_channel_members

        def members(chanid, params):
            if chanid == 'left':
                raise RuntimeError('403')
            return real(chanid, params)
        self.bot.mmDriver.channels.get_channel_members = members
        with self.assertLogs('MatterBot', level='WARNING'):
            access = self.access(['uid-alice', 'uid-bob', 'uid-carol', 'uid-gone'])
        self.assertEqual(access, {'uid-alice': {'soc': 'SOC'}, 'uid-bob': {'ir': 'Incident'}, 'uid-carol': {}})
        # Deactivated: not even asked about.
        self.assertNotIn('uid-gone', access)

    def test_nothing_when_recording_is_off_or_the_check_fails(self):
        self.bot['_seen'] = None
        self.assertEqual(self.access(['uid-alice']), {})
        self.bot['_seen'] = self.seen

        def broken(userid):
            raise RuntimeError('mattermost is down')
        self.bot.mmDriver.users.get_user = broken
        with self.assertLogs('MatterBot', level='ERROR') as logs:
            self.assertEqual(self.access(['uid-alice']), {})
        self.assertIn("they see no channel's lookups", logs.output[0])


class SelfServiceServiceTests(StoreCase):
    service = ServiceTests.service
    call = ServiceTests.call

    def test_a_stale_self_service_key_sees_and_calls_nothing(self):
        service = self.service()
        token = self.store.issue('user.alice', ['domains'], 60, 500, owner='uid-alice')
        self.assertEqual([t['name'] for t in service.tool_definitions(self.store.authenticate(token))],
                         ['domains', 'ioc_lookup', 'list_modules'])
        self.clock.tick(901)
        key = self.store.authenticate(token)
        self.assertEqual([t['name'] for t in service.tool_definitions(key)], ['ioc_lookup', 'list_modules'])
        with self.assertLogs('MatterBot', level='WARNING'):
            self.assertEqual(self.call(service, 'domains', 'example.com', key),
                             ('There is no `domains` tool available.', False))
            self.assertFalse(self.call(service, 'ioc_lookup', 'example.com', key)[1])


HAVE_HTTP = all(importlib.util.find_spec(name) for name in
                ('mcp', 'uvicorn', 'starlette', 'httpx2', 'configargparse', 'yaml'))

HTTP_CLIENT = textwrap.dedent("""
    import asyncio, json, sys
    import httpx2
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    async def one(url, token, calls):
        out = {}
        async with httpx2.AsyncClient(headers={'Authorization': 'Bearer ' + token}, timeout=60) as http:
            async with streamable_http_client(url, http_client=http) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    out['tools'] = [t.name for t in (await session.list_tools()).tools]
                    out['calls'] = []
                    for name, arguments in calls:
                        result = await session.call_tool(name, arguments)
                        out['calls'].append([result.is_error, result.content[0].text])
        return out

    async def main():
        url, jobs = sys.argv[1], json.loads(sys.argv[2])
        # At the same time, so that one key's request cannot be answered as another's.
        results = await asyncio.gather(*(one(url, token, calls) for token, calls in jobs))
        print(json.dumps(results))

    asyncio.run(main())
""")


@unittest.skipUnless(HAVE_HTTP, 'needs the mcp SDK with its HTTP parts, ConfigArgParse and PyYAML')
class HttpEndToEndTests(unittest.TestCase):
    """The real server process on a local port, the keys issued with the real
    command line, and the SDK's own HTTP client."""

    def setUp(self):
        self.tree = CommandTree(dict(FIXTURE))
        self.addCleanup(self.tree.close)
        self.workdir = Path(tempfile.mkdtemp(prefix='mbhttp-'))
        self.addCleanup(lambda: shutil.rmtree(self.workdir, ignore_errors=True))
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
        self.logfile = self.workdir / 'mcp.log'
        self.config = self.workdir / 'config.yaml'
        self.config.write_text(
            f'Matterbot:\n  host: "unused"\n'
            f'Modules:\n  commanddir: "{self.tree.dir}"\n  statefile: "{self.workdir / "state.db"}"\n'
            f'MCP:\n  blocked_modules: ["boom"]\n  logfile: "{self.logfile}"\n  port: {self.port}\n'
            f'debug: False\n')
        self.url = f'http://127.0.0.1:{self.port}/mcp'

    def cli(self, *words):
        run = subprocess.run([sys.executable, str(ROOT / 'matterbot_mcp.py'), '--config', str(self.config),
                              'keys', *words], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 0, run.stderr[-2000:])
        return run.stdout

    def issue(self, *words):
        return re.search(r'`(mbk_[\w-]+)`', self.cli('issue', *words)).group(1)

    def start(self):
        server = subprocess.Popen([sys.executable, str(ROOT / 'matterbot_mcp.py'), '--config', str(self.config),
                                   '--http'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def stop():
            server.terminate()
            try:
                server.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.communicate()
        self.addCleanup(stop)
        deadline = time.time() + 30
        while time.time() < deadline:
            if server.poll() is not None:
                self.fail('the server stopped: ' + server.communicate()[1][-2000:])
            try:
                socket.create_connection(('127.0.0.1', self.port), timeout=0.5).close()
                return
            except OSError:
                time.sleep(0.1)
        self.fail('the server did not start listening')

    def post(self, token=None):
        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {}}).encode()
        headers = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
        if token is not None:
            headers['Authorization'] = 'Bearer ' + token
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url, body, headers), timeout=20) as answer:
                return answer.status, answer.read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    def client(self, jobs):
        script = self.workdir / 'client.py'
        script.write_text(HTTP_CLIENT)
        run = subprocess.run([sys.executable, str(script), self.url, json.dumps(jobs)],
                             capture_output=True, text=True, timeout=90)
        self.assertEqual(run.returncode, 0, run.stderr[-3000:])
        return json.loads(run.stdout)

    def test_keys_decide_who_gets_in_what_they_see_and_how_much_they_may_call(self):
        alice = self.issue('alice', 'modules=domains,addresses')
        bob = self.issue('bob', 'modules=domains', 'per_hour=2')
        self.assertIn('cannot be exposed', self.cli('issue', 'mallory', 'modules=boom'))
        self.start()

        # No key, a wrong key, a key-shaped guess: refused before MCP is spoken.
        for token in (None, '', 'not-a-key', 'mbk_' + 'A' * 43, alice[:-1]):
            status, body = self.post(token)
            self.assertEqual(status, 401, (token, body))
            self.assertNotIn('domains', body)
        self.assertEqual(self.post(alice)[0], 200)

        alice_out, bob_out = self.client([
            [alice, [['domains', {'query': 'example.com'}], ['addresses', {'query': '8.8.8.8'}],
                     ['big', {'query': 'example.com'}]]],
            [bob, [['addresses', {'query': '8.8.8.8'}], ['domains', {'query': 'a.example'}],
                   ['domains', {'query': 'b.example'}], ['domains', {'query': 'c.example'}]]],
        ])
        self.assertEqual(alice_out['tools'], ['addresses', 'domains', 'ioc_lookup', 'list_modules'])
        self.assertEqual(bob_out['tools'], ['domains', 'ioc_lookup', 'list_modules'])
        self.assertEqual(alice_out['calls'][0][0], False)
        self.assertIn('as key:alice in mcp', alice_out['calls'][0][1])
        self.assertEqual(alice_out['calls'][1], [False, 'addresses saw 8.8.8.8'])
        self.assertEqual(alice_out['calls'][2], [True, 'There is no `big` tool available.'])
        self.assertEqual(bob_out['calls'][0], [True, 'There is no `addresses` tool available.'])
        self.assertIn('as key:bob in mcp', bob_out['calls'][1][1])
        self.assertEqual(bob_out['calls'][2][0], False)
        self.assertEqual(bob_out['calls'][3][0], True)
        self.assertIn('the budget of key `bob`, 2 calls per hour, is used up', bob_out['calls'][3][1])

        usage = self.cli('usage')
        self.assertIn('| alice | addresses | 1 | 0 | 0 |', usage)
        self.assertIn('| alice | - | 0 | 0 | 1 |', usage)
        self.assertIn('| bob | domains | 2 | 0 | 1 |', usage)

        # Revoked while the server runs: the very next request is refused.
        self.assertIn('revoked', self.cli('revoke', 'alice'))
        self.assertEqual(self.post(alice)[0], 401)
        self.assertEqual(self.post(bob)[0], 200)

        log = self.logfile.read_text()
        self.assertIn('caller=key:alice', log)
        self.assertIn('mcp: DENIED request reason=unknown-key', log)
        for token in (alice, bob):
            self.assertNotIn(token, log)
            self.assertNotIn(token, (self.workdir / 'state.db').read_bytes().decode('latin-1'))


    def test_a_self_service_key_lapses_when_nobody_re_checks_it_and_returns_when_they_do(self):
        self.config.write_text(self.config.read_text().replace(
            'MCP:\n', 'MCP:\n  self_service: True\n  self_service_grant: 2\n'))
        store = matterbot_keys.KeyStore(self.workdir / 'state.db')
        token = store.issue('user.alice', ['domains'], 60, 500, issued_by='self-service', owner='uid-alice')
        self.start()

        def tools():
            return self.client([[token, []]])[0]['tools']

        self.assertEqual(tools(), ['domains', 'ioc_lookup', 'list_modules'])
        time.sleep(2.5)                                    # MatterBot did not check in
        self.assertEqual(tools(), ['ioc_lookup', 'list_modules'])
        store.refresh('uid-alice', ['addresses'])          # it does, and the channels have changed
        self.assertEqual(tools(), ['addresses', 'ioc_lookup', 'list_modules'])
        store.revoke_owner('uid-alice')
        self.assertEqual(self.post(token)[0], 401)


if __name__ == '__main__':
    unittest.main()
