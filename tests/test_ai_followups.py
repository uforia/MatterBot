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


class GoDeeperTests(unittest.IsolatedAsyncioTestCase):
    async def _text(self, answer, message='@ai check evil.example.com', config=None,
                    registry=None, allowed=True, replies=None):
        poster = StubPoster()
        llm = FakeLLM(replies or [_answer(answer)])
        await _handle(_analyst(llm, poster=poster, config=config, allowed=allowed,
                               registry=registry if registry is not None else _wide_registry()),
                      message)
        return _reply_post(poster)['text'], llm

    async def test_a_tool_the_model_did_not_call_becomes_a_command_to_run(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh evil.example.com -- its certificates may show siblings')
        self.assertIn('**Go deeper** (lookups you can run yourself):\n'
                      '- `@crtsh evil.example.com`: its certificates may show siblings', text)
        self.assertNotIn('Follow-up:', text)

    async def test_a_lookup_that_already_ran_this_turn_is_not_suggested(self):
        text, _llm = await self._text(None, replies=[
            _tool_call('crtsh', 'evil.example.com'),
            _answer(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- again')])
        self.assertNotIn('Go deeper', text)
        self.assertNotIn('Follow-up:', text)

    async def test_an_indicator_the_analyst_did_not_approve_is_not_suggested(self):
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: crtsh other.example.net -- a sibling')
        self.assertNotIn('Go deeper', text)
        self.assertNotIn('@crtsh', text)

    async def test_a_module_that_does_not_take_the_type_is_not_suggested(self):
        text, _llm = await self._text(f'{VERDICT}\nFollow-up: malwarebazaar evil.example.com -- x')
        self.assertNotIn('Go deeper', text)

    async def test_an_unknown_or_unlisted_module_is_not_suggested(self):
        # diceroll exists but is neither an AI tool nor on the operator's list.
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: diceroll evil.example.com -- x\n'
            'Follow-up: nosuchmodule evil.example.com -- y', config=EXTRAS)
        self.assertNotIn('Go deeper', text)

    async def test_a_module_the_user_may_not_run_here_is_not_suggested(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh evil.example.com -- x\n'
            'Follow-up: dnstwister evil.example.com -- y', config=EXTRAS, allowed=False)
        self.assertNotIn('Go deeper', text)

    async def test_an_operator_listed_module_is_offered_to_the_model_and_can_be_suggested(self):
        text, llm = await self._text(
            f'{VERDICT}\nFollow-up: dnstwister evil.example.com -- lookalikes of a phishing host\n'
            'Follow-up: ransomlook lockbit -- the family ThreatFox names', config=EXTRAS)
        system = llm.requests[0]['messages'][0]['content']
        self.assertIn('Follow-up modules (you cannot call these', system)
        self.assertIn('- ransomlook: Look up a ransomware group.', system)
        self.assertNotIn('dnstwister', [t['function']['name'] for t in llm.requests[0]['tools']])
        self.assertIn('- `@dnstwister evil.example.com`: lookalikes of a phishing host', text)
        self.assertIn('- `@ransomlook lockbit`: the family ThreatFox names', text)

    async def test_without_the_operators_list_the_prompt_names_no_extra_modules(self):
        _text, llm = await self._text(VERDICT)
        self.assertNotIn('you cannot call these', llm.requests[0]['messages'][0]['content'])

    async def test_a_name_is_only_accepted_for_an_operator_listed_free_text_module(self):
        # crtsh is an AI tool and dnstwister takes domains only: neither gets a name.
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh lockbit -- x\nFollow-up: dnstwister lockbit -- y\n'
            'Follow-up: ransomlook lock`bit; rm -- z', config=EXTRAS)
        self.assertNotIn('Go deeper', text)

    async def test_at_most_three_and_no_repeats(self):
        lines = '\n'.join([
            'Follow-up: crtsh evil.example.com -- a', 'Follow-up: crtsh evil.example.com -- again',
            'Follow-up: dnstwister evil.example.com -- b', 'Follow-up: ransomlook lockbit -- c',
            'Follow-up: ransomlook akira -- d'])
        text, _llm = await self._text(f'{VERDICT}\n{lines}', config=EXTRAS)
        self.assertEqual(text.count('\n- `@'), 3)
        self.assertNotIn('akira', text)
        self.assertNotIn('again', text)

    async def test_the_reason_cannot_break_out_of_its_line_or_carry_a_link(self):
        text, _llm = await self._text(
            f'{VERDICT}\nFollow-up: crtsh evil.example.com -- see `x` and bad.example.org now')
        self.assertIn('- `@crtsh evil.example.com`: see x and `bad.example.org` now', text)

    async def test_follow_ups_sit_above_the_source_footer(self):
        text, _llm = await self._text(None, replies=[
            _tool_call('circlpdns', 'evil.example.com'),
            _answer(f'{VERDICT}\nFollow-up: crtsh evil.example.com -- certificates')])
        self.assertLess(text.index('**Go deeper**'), text.index('_Queried '))

    async def test_a_reply_of_follow_ups_only_still_says_something(self):
        text, _llm = await self._text('Follow-up: crtsh evil.example.com -- certificates')
        self.assertTrue(text.startswith('I have no answer for this one.'))
        self.assertIn('`@crtsh evil.example.com`', text)

    async def test_switched_off_the_prompt_does_not_ask_for_them(self):
        _text, llm = await self._text(VERDICT, config=dict(EXTRAS, followups=False))
        system = llm.requests[0]['messages'][0]['content']
        self.assertNotIn('Follow-up', system)

    def test_a_bad_module_list_stops_startup(self):
        with self.assertRaises(ValueError):
            _analyst(FakeLLM([]), config={'followup_modules': 'ransomlook'})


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
