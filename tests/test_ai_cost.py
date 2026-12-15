"""Under each answer, in small print: its model calls, tokens, time and, when known, its price."""

import unittest

import ai_analyst
from test_ai_analyst import (CRTSH_TOOL, LEAKED_INVENTED_CALL, REAL_CALL, FakeLLM, FakeResponse, FakeSession,
                             StubExecutor, StubPoster, _analyst, _answer, _content_reply, _handle, _reply_post,
                             _tool_call)

VERDICT = '**Verdict for evil.example.com: MALICIOUS** -- ThreatFox lists it as LockBit C2.'
CARD = f'{VERDICT}\n\nThreatFox saw it on 2026-12-01.'


class HeaderResponse(FakeResponse):
    def __init__(self, payload, headers=None):
        super().__init__(payload)
        self.headers = headers or {}


def _body(content='hi', usage=None):
    body = {'choices': [{'message': {'role': 'assistant', 'content': content}}]}
    if usage is not None:
        body['usage'] = usage
    return body


def _used(reply, prompt, completion, cost=None):
    """A scripted model reply that reports its usage."""
    reply = dict(reply)
    reply['usage'] = {'calls': 1, 'input': prompt, 'output': completion, 'cost': cost}
    return reply


class ReplyUsageTests(unittest.TestCase):
    def test_tokens_from_usage(self):
        usage = ai_analyst.reply_usage(_body(usage={'prompt_tokens': 1200, 'completion_tokens': 80}))
        self.assertEqual(usage, {'calls': 1, 'input': 1200, 'output': 80, 'cost': None})

    def test_the_price_litellm_reports_in_its_header(self):
        usage = ai_analyst.reply_usage(_body(usage={'prompt_tokens': 1, 'completion_tokens': 2}),
                                       {'X-LiteLLM-Response-Cost': '0.00042'})
        self.assertEqual(usage['cost'], 0.00042)

    def test_or_a_cost_in_usage(self):
        usage = ai_analyst.reply_usage(_body(usage={'prompt_tokens': 1, 'completion_tokens': 2, 'cost': 0.25}))
        self.assertEqual(usage['cost'], 0.25)

    def test_nothing_usable_is_nothing(self):
        for usage, headers in (({}, {}), ({'prompt_tokens': '12', 'completion_tokens': True}, {}),
                               ({'prompt_tokens': -1, 'cost': 'nan'}, {'x-litellm-response-cost': 'inf'}),
                               ({'cost': -2}, {'x-litellm-response-cost': 'free'}), (['x'], None)):
            self.assertEqual(ai_analyst.reply_usage(_body(usage=usage), headers),
                             {'calls': 1, 'input': None, 'output': None, 'cost': None}, usage)

    def test_the_client_returns_it_with_the_reply(self):
        session = FakeSession(HeaderResponse(_body(usage={'prompt_tokens': 10, 'completion_tokens': 5}),
                                             {'x-litellm-response-cost': '0.01'}))
        client = ai_analyst.LLMClient(base_url='http://llm/v1', api_key='k', model='m', timeout=5, session=session)
        reply = client.chat([{'role': 'user', 'content': 'hi'}], [])
        self.assertEqual(reply['usage'], {'calls': 1, 'input': 10, 'output': 5, 'cost': 0.01})

    def test_a_response_without_headers_still_counts_its_tokens(self):
        session = FakeSession(FakeResponse(_body(usage={'prompt_tokens': 3, 'completion_tokens': 4})))
        client = ai_analyst.LLMClient(base_url='http://llm/v1', api_key='k', model='m', timeout=5, session=session)
        self.assertEqual(client.chat([{'role': 'user', 'content': 'hi'}], [])['usage']['input'], 3)

    def test_a_request_repeated_in_prompt_mode_counts_both(self):
        first, second = _content_reply(LEAKED_INVENTED_CALL), _content_reply(REAL_CALL)
        first._payload['usage'] = {'prompt_tokens': 100, 'completion_tokens': 10}
        second._payload['usage'] = {'prompt_tokens': 150, 'completion_tokens': 20}
        client = ai_analyst.LLMClient(base_url='http://llm/v1', api_key='k', model='m', timeout=5,
                                      tool_mode='auto', session=FakeSession(first, second))
        with self.assertLogs('MatterBot', level='WARNING'):
            reply = client.chat([{'role': 'user', 'content': 'hi'}], [CRTSH_TOOL])
        self.assertEqual(reply['usage'], {'calls': 2, 'input': 250, 'output': 30, 'cost': None})


class CostFooterTests(unittest.TestCase):
    def test_everything_known(self):
        usage = {'calls': 3, 'input': 12431, 'output': 1104, 'cost': 0.0042}
        self.assertEqual(ai_analyst.cost_footer(usage, 18.4, 'qwen3-27b'),
                         'qwen3-27b · 3 model calls · 12,431 tokens in, 1,104 out · 18 s · $0.0042')

    def test_no_tokens_and_no_price_are_left_out(self):
        self.assertEqual(ai_analyst.cost_footer({'calls': 1, 'input': None, 'output': None, 'cost': None}, 4.25),
                         '1 model call · 4.2 s')

    def test_a_price_from_the_configured_rates(self):
        usage = {'calls': 2, 'input': 1_000_000, 'output': 100_000, 'cost': None}
        self.assertEqual(ai_analyst.cost_footer(usage, 30, price={'input': 3.0, 'output': 15.0}),
                         '2 model calls · 1,000,000 tokens in, 100,000 out · 30 s · $4.50')

    def test_a_reported_price_wins_over_the_configured_one(self):
        usage = {'calls': 1, 'input': 10, 'output': 10, 'cost': 0.5}
        self.assertTrue(ai_analyst.cost_footer(usage, 1, price={'input': 99.0, 'output': 99.0}).endswith('$0.50'))

    def test_a_free_answer_says_so(self):
        self.assertTrue(ai_analyst.cost_footer({'calls': 1, 'input': 1, 'output': 1, 'cost': 0.0}, 1).endswith('$0'))

    def test_a_price_only_when_known_for_the_whole_answer(self):
        merged = ai_analyst.merge_usage({'calls': 1, 'input': 5, 'output': 5, 'cost': 0.1},
                                        {'calls': 1, 'input': 5, 'output': 5, 'cost': None})
        self.assertEqual(merged, {'calls': 2, 'input': 10, 'output': 10, 'cost': None})
        self.assertNotIn('$', ai_analyst.cost_footer(merged, 2))

    def test_the_prices_are_checked_at_startup(self):
        self.assertIsNone(ai_analyst.normalise_price({}))
        self.assertEqual(ai_analyst.normalise_price({'input': 1, 'output': 2.5}), {'input': 1.0, 'output': 2.5})
        for bad in ({'input': -1}, {'input': 'cheap'}, {'in': 1}, [1, 2], {'output': True}):
            with self.assertRaises(ValueError, msg=bad):
                ai_analyst.normalise_price(bad)
        with self.assertRaises(ValueError):
            _analyst(FakeLLM([]), config={'price_per_million': {'input': 'x'}})


class PostedFooterTests(unittest.IsolatedAsyncioTestCase):
    async def answer(self, replies, config=None):
        poster = StubPoster()
        llm = FakeLLM(replies)
        llm.model = 'qwen3-27b'
        analyst = _analyst(llm, executor=StubExecutor(), poster=poster, config=config)
        # The analyst's own clock: 12 s from the question to the answer. Not
        # time.monotonic itself, which the event loop reads as well.
        times = iter([100.0] + [112.0] * 10)
        analyst.clock = lambda: next(times)
        await _handle(analyst, '@ai is evil.example.com bad?')
        return _reply_post(poster)

    async def test_a_card_gets_it_as_its_footer_summed_over_every_round(self):
        post = await self.answer([_used(_tool_call('crtsh', 'evil.example.com'), 900, 40, 0.001),
                                  _used(_answer(CARD), 1500, 120, 0.002)])
        attachments = post['props']['attachments']
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0]['title'], 'Verdict for evil.example.com: MALICIOUS')
        self.assertEqual(attachments[0]['footer'],
                         'qwen3-27b · 2 model calls · 2,400 tokens in, 160 out · 12 s · $0.0030')

    async def test_a_plain_answer_gets_a_footer_of_its_own(self):
        post = await self.answer([_used(_answer('I have no answer for this one.'), 200, 10)])
        self.assertEqual(post['message'], 'I have no answer for this one.')
        self.assertEqual(post['props']['attachments'],
                         [{'fallback': 'qwen3-27b · 1 model call · 200 tokens in, 10 out · 12 s',
                           'footer': 'qwen3-27b · 1 model call · 200 tokens in, 10 out · 12 s'}])
        # Not a card: nothing of the footer is kept as the answer's text.
        self.assertNotIn(ai_analyst.PROP_CARD_HEAD, post['props'])

    async def test_the_model_never_reads_it_back(self):
        for replies in ([_used(_answer(CARD), 10, 10, 0.5)], [_used(_answer('Plain.'), 10, 10, 0.5)]):
            post = await self.answer(replies)
            self.assertNotIn('model call', post['text'])
            self.assertNotIn('$0.50', post['text'])

    async def test_an_endpoint_that_reports_nothing_still_shows_calls_and_time(self):
        post = await self.answer([_answer(CARD)])
        self.assertEqual(post['props']['attachments'][0]['footer'], 'qwen3-27b · 1 model call · 12 s')

    async def test_with_the_setting_off_there_is_none(self):
        post = await self.answer([_used(_answer(CARD), 10, 10, 0.5)], config={'cost_footer': False})
        self.assertNotIn('footer', post['props']['attachments'][0])
        plain = await self.answer([_used(_answer('Plain.'), 10, 10)], config={'cost_footer': False})
        self.assertNotIn('attachments', plain['props'])

    async def test_configured_prices_for_an_endpoint_that_reports_none(self):
        post = await self.answer([_used(_answer(CARD), 1_000_000, 0)],
                                 config={'price_per_million': {'input': 2.0, 'output': 8.0}})
        self.assertTrue(post['props']['attachments'][0]['footer'].endswith(' · $2.00'))


if __name__ == '__main__':
    unittest.main()
