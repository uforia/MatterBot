"""The two things the analyst can do next: follow-up lookups and hunt queries.

A follow-up is a bot command the model suggests and code checks. A hunt is a
search for the analyst's own environment, given on request. Both are in
ai_analyst.py; the helpers come from test_ai_analyst.py.
"""

import unittest

import ai_analyst
from test_ai_analyst import (FakeLLM, StubExecutor, StubPoster, _analyst, _answer, _handle,
                             _registry, _reply, _reply_post, _tool_call, _user)

VERDICT = '**Verdict for evil.example.com: MALICIOUS** -- ThreatFox lists it as LockBit C2.'


def _wide_registry():
    registry = dict(_registry())
    registry['ransomlook'] = {'binds': ['@ransomlook'], 'accepts': None, 'aitool': False,
                              'help': {'DEFAULT': {'desc': 'Look up a ransomware\n group.'}}}
    registry['dnstwister'] = {'binds': ['@dnstwister'], 'accepts': ['domain'], 'aitool': False,
                              'help': {'DEFAULT': {'desc': 'Find lookalike domains.'}}}
    return registry


EXTRAS = {'followup_modules': ['ransomlook', 'dnstwister']}


class SplitFollowupTests(unittest.TestCase):
    def test_lines_are_parsed_and_taken_out_of_the_reply(self):
        clean, wanted = ai_analyst.split_followups(
            f'{VERDICT}\n- one bullet\n\nFollow-up: crtsh evil.example.com -- see its certificates\n'
            '- **Follow-up:** `@RansomLook` `lockbit` — the family is named\n')
        self.assertEqual(clean, f'{VERDICT}\n- one bullet')
        self.assertEqual(wanted, [('crtsh', 'evil.example.com', 'see its certificates'),
                                  ('ransomlook', 'lockbit', 'the family is named')])

    def test_a_malformed_line_is_removed_and_not_returned(self):
        clean, wanted = ai_analyst.split_followups('Answer.\nFollow-up: crtsh\nFollow-up: just prose')
        self.assertEqual((clean, wanted), ('Answer.', []))

    def test_a_reply_without_follow_ups_is_untouched(self):
        self.assertEqual(ai_analyst.split_followups('Answer.\n\nMore.'), ('Answer.\n\nMore.', []))

    def test_the_rule_is_in_the_prompt_unless_switched_off(self):
        self.assertIn('Follow-up: <module> <query> --', ai_analyst.default_system_prompt())
        without = ai_analyst.default_system_prompt(followups=False)
        self.assertNotIn('Follow-up', without)
        self.assertNotIn('{', without)


EVIDENCE = 'LockBit C2 panel seen on port 8443; certificate CN=mail.evil.example.com'
WHY = 'LockBit panels often share a certificate'


class FollowupGateTests(unittest.TestCase):
    """The checks that need no model: is this suggestion worth showing?"""

    def test_an_anchor_is_a_specific_term_the_evidence_also_has(self):
        for reason, expected in (
                ('other hosts tied to LockBit may show up', 'LockBit'),
                ('see what else answers on port 8443', '8443'),
                ('its certificate names mail.evil.example.com', 'mail.evil.example.com'),
                ('would add more context', None),
                ('a second opinion from another source', None),
                # A capital that only starts the sentence is not a name.
                ('Certificate history would help', None),
                # General terms and a source's own name point at nothing.
                ('passive DNS may show more C2 hosts', None),
                ('not yet in Circlpdns or VT', None),
                # Specific, but not something this evidence said.
                ('may be tied to QakBot', None),
                ('seen again in 2026', None)):
            self.assertEqual(
                ai_analyst.evidence_anchor(reason, EVIDENCE + ' via circlpdns in 2026',
                                           ('circlpdns',)), expected, reason)

    def test_the_indicator_itself_is_not_an_anchor(self):
        refusal = ai_analyst.followup_refusal(
            '8.8.8.8', False, 'more on 8.8.8.8 would help', {'8.8.8.8': 'SUSPICIOUS'},
            ('SUSPICIOUS',), 'answers for 8.8.8.8')
        self.assertEqual(refusal, 'the reason names nothing from the evidence for this indicator')

    def test_the_verdict_of_that_indicator_decides(self):
        labels = {'evil.example.com': 'MALICIOUS', '8.8.8.8': 'BENIGN'}
        allowed = ai_analyst.DEFAULT_FOLLOWUP_VERDICTS
        self.assertIsNone(ai_analyst.followup_refusal(
            'evil.example.com', False, WHY, labels, allowed, EVIDENCE))
        for value in ('8.8.8.8', 'never.example.org'):
            self.assertEqual(
                ai_analyst.followup_refusal(value, False, WHY, labels, allowed, EVIDENCE),
                'no verdict that calls for a follow-up', value)

    def test_a_name_has_to_be_in_the_evidence(self):
        labels = {'evil.example.com': 'MALICIOUS'}
        allowed = ai_analyst.DEFAULT_FOLLOWUP_VERDICTS
        self.assertIsNone(ai_analyst.followup_refusal('lockbit', True, '', labels, allowed, EVIDENCE))
        self.assertEqual(ai_analyst.followup_refusal('akira', True, '', labels, allowed, EVIDENCE),
                         'the name is not in the evidence')
        self.assertEqual(ai_analyst.followup_refusal('lockbit', True, '', {}, allowed, EVIDENCE),
                         'no verdict that calls for a follow-up')

    def test_under_a_settled_verdict_one_more_source_of_the_same_kind_is_dropped(self):
        allowed = ai_analyst.DEFAULT_FOLLOWUP_VERDICTS
        for label, expected in (
                ('MALICIOUS', 'a source of this kind already answered and the verdict is settled'),
                # One more feed can still move these verdicts.
                ('SUSPICIOUS', None), ('INCONCLUSIVE', None)):
            self.assertEqual(ai_analyst.followup_refusal(
                'evil.example.com', False, WHY, {'evil.example.com': label}, allowed, EVIDENCE,
                same_kind=True), expected, label)
        self.assertIsNone(ai_analyst.followup_refusal(
            'evil.example.com', False, WHY, {'evil.example.com': 'MALICIOUS'}, allowed, EVIDENCE,
            same_kind=False))

    def test_every_built_in_kind_names_real_modules_once(self):
        import os
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'commands')
        seen = []
        for modules in ai_analyst.SOURCE_KINDS.values():
            for module in modules:
                self.assertTrue(os.path.isfile(os.path.join(root, module, 'command.py')), module)
                seen.append(module)
        self.assertEqual(len(seen), len(set(seen)))

    def test_the_config_can_add_and_move_kinds(self):
        kinds = ai_analyst.source_kinds({'intel': ['VirusTotal'], 'leaks': ['ransomlook']})
        self.assertEqual(kinds['virustotal'], 'intel')
        self.assertEqual(kinds['ransomlook'], 'leaks')
        self.assertEqual(kinds['misp'], 'intel')
        for bad in (['intel'], {'intel': 'misp'}, {'': ['misp']}, {'intel': [5]}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ai_analyst.source_kinds(bad)

    def test_the_source_footer_of_an_earlier_reply_is_read(self):
        text = ('Answer.\n\n_Queried `evil.example.com`: crtsh → ok, circlpdns → failed; '
                '`8.8.8.8`: circlpdns → ok_\n\n_Incomplete: circlpdns (failed) did not return._')
        self.assertEqual(ai_analyst.queried_ok(text),
                         {('crtsh', 'evil.example.com'), ('circlpdns', '8.8.8.8')})
        self.assertEqual(ai_analyst.queried_ok('No footer here.'), set())

    def test_bad_settings_stop_startup(self):
        for config in ({'followup_modules': 'ransomlook'}, {'followup_verdicts': ['BAD']},
                       {'followup_verdicts': 'MALICIOUS'}, {'max_followups': -1},
                       {'max_followups': True}, {'max_followups': '2'},
                       {'source_kinds': ['intel']}):
            with self.assertRaises(ValueError, msg=repr(config)):
                _analyst(FakeLLM([]), config=config)


class GoDeeperTests(unittest.IsolatedAsyncioTestCase):
    async def _text(self, answer, message='@ai check evil.example.com', config=None,
                    registry=None, allowed=True, replies=None, thread=None):
        poster = StubPoster()
        # One lookup runs first, so the turn has evidence for a reason to name.
        llm = FakeLLM(replies or [_tool_call('circlpdns', 'evil.example.com'), _answer(answer)])
        await _handle(_analyst(llm, poster=poster, config=config, allowed=allowed, thread=thread,
                               executor=StubExecutor(EVIDENCE),
                               registry=registry if registry is not None else _wide_registry()),
                      message)
        return _reply_post(poster)['text'], llm

    async def test_a_tool_the_model_did_not_call_becomes_a_command_to_run(self):
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}')
        self.assertIn('**Go deeper** (lookups you can run yourself):\n'
                      f'- `@crtsh evil.example.com`: {WHY}', text)
        self.assertNotIn('Follow-up:', text)

    async def test_a_reason_mentions_no_one(self):
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY} @here')
        self.assertIn(f'- `@crtsh evil.example.com`: {WHY} @\u200bhere', text)

    async def test_a_reason_that_names_nothing_from_the_evidence_is_dropped(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh evil.example.com -- would add more context')
        self.assertNotIn('Go deeper', text)
        self.assertNotIn('Follow-up:', text)

    async def test_a_turn_without_lookups_has_no_evidence_and_so_no_follow_ups(self):
        text, _llm = await self._text(None, replies=[
            _answer(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}')])
        self.assertNotIn('Go deeper', text)

    async def test_only_a_verdict_that_leaves_something_to_chase_gets_one(self):
        for label, shown in (('MALICIOUS', True), ('SUSPICIOUS', True), ('INCONCLUSIVE', True),
                             ('BENIGN', False), ('NO KNOWN BAD', False)):
            text, _llm = await self._text(f'**Verdict for evil.example.com: {label}** -- why.\n'
                                          f'Follow-up: crtsh evil.example.com -- {WHY}')
            self.assertEqual('Go deeper' in text, shown, label)
        text, _llm = await self._text(f'No verdict here.\nFollow-up: crtsh evil.example.com -- {WHY}')
        self.assertNotIn('Go deeper', text)

    async def test_the_verdicts_that_get_one_are_set_in_the_config(self):
        answer = (f'**Verdict for evil.example.com: NO KNOWN BAD** -- why.\n'
                  f'Follow-up: crtsh evil.example.com -- {WHY}')
        text, _llm = await self._text(answer, config={'followup_verdicts': ['NO KNOWN BAD']})
        self.assertIn('Go deeper', text)
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}',
                                      config={'followup_verdicts': []})
        self.assertNotIn('Go deeper', text)

    async def test_a_reason_may_not_lean_on_another_indicators_evidence(self):
        # LockBit is in the results for the domain; nothing came back for the IP.
        answer = (f'{VERDICT}\n**Verdict for 8.8.8.8: SUSPICIOUS** -- why.\n'
                  'Follow-up: circlpdns 8.8.8.8 -- given the LockBit panel in the same case')
        text, _llm = await self._text(answer, message='@ai check evil.example.com and 8.8.8.8',
                                      replies=[_tool_call('crtsh', 'evil.example.com'),
                                               _answer(answer)])
        self.assertNotIn('Go deeper', text)

    async def test_under_malicious_only_a_new_kind_of_source_is_suggested(self):
        registry = _wide_registry()
        registry['dnsdumpster'] = {'binds': ['@dnsdumpster'], 'accepts': ['domain'],
                                   'aitool': True, 'help': {'DEFAULT': {'desc': 'DNS records.'}}}
        # circlpdns (passive DNS) answered: dnsdumpster is the same kind, crtsh is not.
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: dnsdumpster evil.example.com -- {WHY}\n'
            f'Follow-up: crtsh evil.example.com -- {WHY}', registry=registry)
        self.assertNotIn('@dnsdumpster', text)
        self.assertIn('`@crtsh evil.example.com`', text)
        suspicious = VERDICT.replace('MALICIOUS', 'SUSPICIOUS')
        text, _llm = await self._text(
            f'{suspicious}\nFollow-up: dnsdumpster evil.example.com -- {WHY}', registry=registry)
        self.assertIn('`@dnsdumpster evil.example.com`', text)

    async def test_a_lookup_that_already_ran_this_turn_is_not_suggested(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: circlpdns evil.example.com -- {WHY}')
        self.assertNotIn('Go deeper', text)

    async def test_a_lookup_that_returned_earlier_in_the_thread_is_not_suggested(self):
        thread = [_user('@ai check evil.example.com'),
                  _reply(f'{VERDICT}\n\n_Queried `evil.example.com`: crtsh → ok_', tool_calls=1)]
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}',
                                      message='@ai look again', thread=thread)
        self.assertNotIn('Go deeper', text)

    async def test_a_lookup_that_failed_earlier_may_be_suggested(self):
        thread = [_user('@ai check evil.example.com'),
                  _reply(f'{VERDICT}\n\n_Queried `evil.example.com`: crtsh → failed_', tool_calls=1)]
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}',
                                      message='@ai look again', thread=thread)
        self.assertIn('`@crtsh evil.example.com`', text)

    async def test_a_suggestion_the_thread_has_already_seen_is_not_repeated(self):
        thread = [_user('@ai check evil.example.com'),
                  _reply(f'{VERDICT}\n\n**Go deeper** (lookups you can run yourself):\n'
                         '- `@crtsh evil.example.com`: earlier reason')]
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}',
                                      message='@ai look again', thread=thread)
        self.assertNotIn('Go deeper', text)

    async def test_an_indicator_the_analyst_did_not_approve_is_not_suggested(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh mail.evil.example.com -- the LockBit certificate names it')
        self.assertNotIn('Go deeper', text)
        self.assertNotIn('@crtsh', text)

    async def test_a_module_that_does_not_take_the_type_is_not_suggested(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: malwarebazaar evil.example.com -- {WHY}')
        self.assertNotIn('Go deeper', text)

    async def test_an_unknown_or_unlisted_module_is_not_suggested(self):
        # diceroll exists but is neither an AI tool nor on the operator's list.
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: diceroll evil.example.com -- {WHY}\n'
            f'Follow-up: nosuchmodule evil.example.com -- {WHY}', config=EXTRAS)
        self.assertNotIn('Go deeper', text)

    async def test_a_module_the_user_may_not_run_here_is_not_suggested(self):
        poster = StubPoster()
        llm = FakeLLM([_answer(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}\n'
                               f'Follow-up: dnstwister evil.example.com -- {WHY}')])
        await _handle(_analyst(llm, poster=poster, config=EXTRAS, allowed=False,
                               registry=_wide_registry()), '@ai check evil.example.com')
        self.assertNotIn('Go deeper', _reply_post(poster)['text'])

    async def test_an_operator_listed_module_is_offered_to_the_model_and_can_be_suggested(self):
        text, llm = await self._text(
            f'{VERDICT}\nFollow-up: dnstwister evil.example.com -- lookalikes of a LockBit domain\n'
            'Follow-up: ransomlook lockbit -- the family the panel belongs to', config=EXTRAS)
        system = llm.requests[0]['messages'][0]['content']
        self.assertIn('Follow-up modules (you cannot call these', system)
        self.assertIn('- ransomlook: Look up a ransomware group.', system)
        self.assertNotIn('dnstwister', [t['function']['name'] for t in llm.requests[0]['tools']])
        self.assertIn('- `@dnstwister evil.example.com`: lookalikes of a LockBit domain', text)
        self.assertIn('- `@ransomlook lockbit`: the family the panel belongs to', text)

    async def test_a_name_the_evidence_does_not_have_is_not_suggested(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: ransomlook akira -- a LockBit affiliate', config=EXTRAS)
        self.assertNotIn('Go deeper', text)

    async def test_without_the_operators_list_the_prompt_names_no_extra_modules(self):
        _text, llm = await self._text(VERDICT)
        self.assertNotIn('you cannot call these', llm.requests[0]['messages'][0]['content'])

    async def test_a_name_is_only_accepted_for_an_operator_listed_free_text_module(self):
        # crtsh is an AI tool and dnstwister takes domains only: neither gets a name.
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh lockbit -- {WHY}\nFollow-up: dnstwister lockbit -- {WHY}\n'
            f'Follow-up: ransomlook lock`bit; rm -- {WHY}', config=EXTRAS)
        self.assertNotIn('Go deeper', text)

    async def test_two_at_most_unless_the_config_says_otherwise(self):
        lines = '\n'.join([
            f'Follow-up: crtsh evil.example.com -- {WHY}',
            f'Follow-up: crtsh evil.example.com -- {WHY} again',
            f'Follow-up: dnstwister evil.example.com -- {WHY}',
            'Follow-up: ransomlook lockbit -- the family'])
        for limit, count in ((None, 2), (3, 3), (0, 0)):
            config = dict(EXTRAS) if limit is None else dict(EXTRAS, max_followups=limit)
            text, _llm = await self._text(f'{VERDICT}\n{lines}', config=config)
            self.assertEqual(text.count('\n- `@'), count, limit)
            self.assertNotIn('again', text)

    async def test_the_reason_cannot_break_out_of_its_line_or_carry_a_link(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh evil.example.com -- LockBit `x` and bad.example.org now')
        self.assertIn('- `@crtsh evil.example.com`: LockBit x and `bad.example.org` now', text)

    async def test_follow_ups_sit_above_the_source_footer(self):
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- {WHY}')
        self.assertLess(text.index('**Go deeper**'), text.index('_Queried '))

    async def test_a_reply_of_follow_ups_only_still_says_something(self):
        text, _llm = await self._text(f'Follow-up: crtsh evil.example.com -- {WHY}')
        self.assertTrue(text.startswith('I have no answer for this one.'))
        self.assertNotIn('Follow-up:', text)

    async def test_switched_off_the_prompt_does_not_ask_for_them(self):
        _text, llm = await self._text(VERDICT, config=dict(EXTRAS, followups=False))
        system = llm.requests[0]['messages'][0]['content']
        self.assertNotIn('Follow-up', system)


class HuntRequestTests(unittest.TestCase):
    LANGUAGES = ('kql', 'spl')

    def test_what_counts_as_a_hunt_request(self):
        for message, expected in (
                ('@ai hunt kql', 'kql'), ('@ai HUNT KQL', 'kql'), ('hunt spl', 'spl'),
                ('@ai full hunt kql', 'kql'), ('@ai hunt kql 8.8.8.8 evil.example.com', 'kql'),
                ('@ai hunt', ''),
                ('@ai hunt for more on this', None), ('@ai hunt this down', None),
                ('@ai hunt kql please', None), ('@ai hunt cobol', None),
                ('@ai can you hunt kql', None), ('@ai is 8.8.8.8 bad?', None)):
            self.assertEqual(ai_analyst.hunt_request(message, '@ai', self.LANGUAGES), expected,
                             message)

    def test_templates_are_validated(self):
        good = {'KQL': {'ip': 'T | where RemoteIP == "{indicator}"'}}
        self.assertEqual(ai_analyst.normalise_hunt_templates(good),
                         {'kql': {'ip': 'T | where RemoteIP == "{indicator}"'}})
        self.assertEqual(ai_analyst.normalise_hunt_templates(None), {})
        for bad in (['kql'], {'kql': 'query'}, {'kql': {'hostname': '{indicator}'}},
                    {'kql': {'ip': 'no placeholder'}}, {'kql': {'ip': 5}}):
            with self.assertRaises(ValueError, msg=repr(bad)):
                ai_analyst.normalise_hunt_templates(bad)


class HuntOfferTests(unittest.IsolatedAsyncioTestCase):
    async def _text(self, answer, config=None):
        poster = StubPoster()
        await _handle(_analyst(FakeLLM([_answer(answer)]), poster=poster, config=config),
                      '@ai check evil.example.com')
        return _reply_post(poster)['text']

    async def test_a_flagged_verdict_gets_the_offer_in_a_code_span(self):
        for label in ('MALICIOUS', 'SUSPICIOUS'):
            text = await self._text(f'**Verdict for evil.example.com: {label}** -- why.')
            self.assertIn('reply `@ai hunt kql` (or name another query language)._', text, label)
            # The bot reads messages word by word: a bare bind would be a command.
            self.assertNotIn('@ai', text.split(), label)

    async def test_other_verdicts_and_plain_answers_get_no_offer(self):
        for answer in ('**Verdict for evil.example.com: BENIGN** -- why.',
                       '**Verdict for evil.example.com: NO KNOWN BAD** -- why.',
                       '**Verdict for evil.example.com: INCONCLUSIVE** -- why.', 'Just prose.'):
            self.assertNotIn('hunt', await self._text(answer), answer)

    async def test_the_offer_can_be_switched_off(self):
        self.assertNotIn('hunt', await self._text(VERDICT, config={'hunt_offer': False}))

    async def test_the_offer_names_a_language_the_operator_has_templates_for(self):
        text = await self._text(VERDICT, config={
            'hunt_templates': {'spl': {'domain': 'index=dns query="{indicator}"'}}})
        self.assertIn('`@ai hunt spl`', text)


class HuntTests(unittest.IsolatedAsyncioTestCase):
    THREAD = [
        _user('@ai check evil.example.com and 8.8.8.8'),
        _reply('**Verdict for `evil.example.com`: MALICIOUS** -- C2.\n'
               '**Verdict for `8.8.8.8`: BENIGN** -- a public resolver.'),
    ]

    async def _hunt(self, message, llm=None, config=None, thread=None, executor=None):
        poster = StubPoster()
        llm = llm or FakeLLM([_answer('```\nDnsEvents | where Name == "evil.example.com"\n```\n'
                                      'Assumes: DnsEvents, Name.')])
        await _handle(_analyst(llm, poster=poster, config=config, executor=executor,
                               thread=self.THREAD if thread is None else thread), message)
        return _reply_post(poster), llm

    async def test_it_hunts_for_the_flagged_indicators_of_the_thread_only(self):
        post, llm = await self._hunt('@ai hunt kql')
        self.assertEqual(len(llm.requests), 1)
        system = llm.requests[0]['messages'][0]['content']
        self.assertIn('the analyst calls "kql"', system)
        self.assertIn('- evil.example.com (domain)', system)
        self.assertNotIn('8.8.8.8', system)
        self.assertEqual(llm.requests[0]['tools'], [])
        self.assertTrue(post['text'].startswith('**Example hunt** (kql) for `evil.example.com`:'))
        self.assertIn('DnsEvents | where Name == "evil.example.com"', post['text'])
        self.assertTrue(post['text'].endswith(f'_{ai_analyst.HUNT_CAVEAT}_'))

    async def test_the_query_stays_as_written_and_the_text_around_it_mentions_no_one(self):
        # The model writes the query; it may quote what it read about the indicator.
        llm = FakeLLM([_answer('@all see https://evil.example/kb first.\n'
                               '```kql\nDnsEvents | where Name == "evil.example.com" '
                               '| project @timestamp\n```')])
        post, _llm = await self._hunt('@ai hunt kql', llm=llm)
        # Two blank lines before the block, which Markdown shows as one (sanitize_prose()).
        self.assertIn('@\u200ball see `https://evil.example/kb` first.\n\n\n'
                      '```kql\nDnsEvents | where Name == "evil.example.com" | project @timestamp\n```',
                      post['text'])

    async def test_it_runs_no_lookups_and_spends_no_budget(self):
        executor = StubExecutor()
        config = {'lookup_plan': {'ip': ['circlpdns']}}
        post, _llm = await self._hunt('@ai hunt kql 8.8.8.8', config=config, executor=executor)
        self.assertEqual(executor.calls, [])
        self.assertEqual(post['props'][ai_analyst.PROP_TOOL_CALLS], 0)

    async def test_an_indicator_named_in_the_request_is_the_one_hunted(self):
        _post, llm = await self._hunt('@ai hunt kql 8.8.8.8')
        system = llm.requests[0]['messages'][0]['content']
        self.assertIn('- 8.8.8.8 (ip)', system)
        self.assertNotIn('evil.example.com', system)

    async def test_the_operators_template_is_used_without_asking_the_model(self):
        config = {'hunt_templates': {'kql': {
            'domain': 'DeviceNetworkEvents | where RemoteUrl has "{indicator}"'}}}
        post, llm = await self._hunt('@ai hunt kql', config=config)
        self.assertEqual(llm.requests, [])
        self.assertEqual(post['text'],
                         "**Hunt for `evil.example.com`** (kql, from this bot's own templates):\n"
                         '```\nDeviceNetworkEvents | where RemoteUrl has "evil.example.com"\n```')

    async def test_a_type_without_a_template_still_goes_to_the_model(self):
        config = {'hunt_templates': {'kql': {'ip': 'T | where IP == "{indicator}"'}}}
        post, llm = await self._hunt('@ai hunt kql 8.8.8.8 evil.example.com', config=config)
        self.assertIn('T | where IP == "8.8.8.8"', post['text'])
        self.assertIn('**Example hunt** (kql) for `evil.example.com`:', post['text'])
        system = llm.requests[0]['messages'][0]['content']
        self.assertNotIn('8.8.8.8', system)

    async def test_an_indicator_that_could_break_out_of_a_query_is_left_out(self):
        config = {'hunt_templates': {'kql': {'url': 'T | where Url == "{indicator}"'}}}
        url = 'http://evil.example.com/a"or"1'
        self.assertIn(url, ai_analyst.extract_indicators(f'x {url}'))
        post, llm = await self._hunt(f'@ai hunt kql {url}', config=config)
        self.assertEqual(llm.requests, [])
        self.assertNotIn('T | where', post['text'])
        self.assertIn('is not safe to put into a query', post['text'])

    async def test_with_nothing_flagged_it_says_so_and_asks_no_model(self):
        thread = [_user('@ai check 8.8.8.8'),
                  _reply('**Verdict for `8.8.8.8`: BENIGN** -- a public resolver.')]
        post, llm = await self._hunt('@ai hunt kql', thread=thread)
        self.assertEqual(llm.requests, [])
        self.assertIn('There is nothing to hunt for yet', post['text'])
        self.assertIn('`@ai hunt kql 203.0.113.7`', post['text'])

    async def test_the_latest_verdict_is_the_one_that_counts(self):
        thread = self.THREAD + [
            _user('@ai look again'),
            _reply('**Verdict for `evil.example.com`: BENIGN** -- it was a sinkhole.', msg_id='m2')]
        post, llm = await self._hunt('@ai hunt kql', thread=thread)
        self.assertEqual(llm.requests, [])
        self.assertIn('There is nothing to hunt for yet', post['text'])

    async def test_a_bare_hunt_lists_the_languages(self):
        post, llm = await self._hunt('@ai hunt', config={'hunt_languages': ['Graylog']})
        self.assertEqual(llm.requests, [])
        self.assertIn('Name a query language, for example `@ai hunt kql`.', post['text'])
        self.assertIn('graylog', post['text'])

    async def test_a_backend_failure_is_reported(self):
        class Broken(object):
            def chat(self, messages, tools):
                raise RuntimeError('down')
        post, _llm = await self._hunt('@ai hunt kql', llm=Broken())
        self.assertIn('I could not reach the AI backend', post['text'])

    async def test_prose_that_starts_with_hunt_is_an_ordinary_question(self):
        post, llm = await self._hunt('@ai hunt for more on this one', llm=FakeLLM([_answer('Sure.')]))
        self.assertEqual(post['text'], 'Sure.')
        self.assertNotIn('the analyst calls', llm.requests[0]['messages'][0]['content'])

    async def test_the_hunt_reply_is_part_of_the_thread_like_any_answer(self):
        post, _llm = await self._hunt('@ai hunt kql')
        self.assertEqual(post['props'][ai_analyst.PROP_KEY], ai_analyst.PROP_REPLY)


if __name__ == '__main__':
    unittest.main()
