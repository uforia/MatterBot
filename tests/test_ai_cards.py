"""An answer that opens with a verdict is posted as a card, and reads back whole."""

import unittest

import ai_analyst
from test_ai_analyst import BOT, FakeLLM, StubPoster, _analyst, _answer, _handle, _reply, _reply_post, _user

VERDICT = '**Verdict for evil.example.com: MALICIOUS** -- ThreatFox lists it as LockBit C2.'
PROSE = 'ThreatFox saw it on 2026-12-01.\n\nNothing else knows it.'
BODY = f'{VERDICT}\n\n{PROSE}'


class AnswerCardTests(unittest.TestCase):
    def test_the_verdict_stays_the_message_and_the_rest_is_the_card(self):
        message, attachments = ai_analyst.answer_card(BODY)
        self.assertEqual(message, VERDICT)
        self.assertEqual(attachments, [{
            'fallback': 'Verdict for evil.example.com: MALICIOUS -- ThreatFox lists it as LockBit C2.',
            'text': PROSE, 'color': '#D24B4E'}])

    def test_message_and_card_put_together_are_the_answer_again(self):
        for body in (BODY, f'{VERDICT}\n\n\n  indented\n\n', f'{VERDICT}\n{VERDICT}\n\nrest'):
            with self.subTest(body=body):
                message, attachments = ai_analyst.answer_card(body)
                self.assertIsNotNone(attachments)
                self.assertEqual(ai_analyst.reply_text(message, {'attachments': attachments}), body)

    def test_the_border_has_the_colour_of_the_worst_verdict(self):
        def colour(*labels):
            head = '\n'.join(f'**Verdict for h{i}.example.com: {label}** -- why.' for i, label in enumerate(labels))
            return ai_analyst.answer_card(f'{head}\n\nrest')[1][0].get('color')
        self.assertEqual(colour('MALICIOUS'), '#D24B4E')
        self.assertEqual(colour('SUSPICIOUS'), '#E8A317')
        self.assertEqual(colour('BENIGN'), '#3DB887')
        self.assertEqual(colour('NO KNOWN BAD'), '#3DB887')
        self.assertIsNone(colour('INCONCLUSIVE'))
        self.assertEqual(colour('BENIGN', 'SUSPICIOUS', 'NO KNOWN BAD'), '#E8A317')
        self.assertEqual(colour('INCONCLUSIVE', 'MALICIOUS'), '#D24B4E')
        self.assertIsNone(colour('BENIGN', 'INCONCLUSIVE'))

    def test_a_verdict_further_down_counts_for_the_colour(self):
        body = f'**Verdict for a.example.com: BENIGN** -- why.\n\nprose\n\n{VERDICT}\n\nmore'
        self.assertEqual(ai_analyst.answer_card(body)[1][0]['color'], '#D24B4E')

    def test_what_is_not_a_card(self):
        for body in ('Just prose.', 'Prose first.\n\n' + VERDICT, VERDICT, VERDICT + '\n\n  \n',
                     VERDICT + '\nprose on the next line\n\nrest', '', None,
                     VERDICT + '\n\n' + 'x' * (ai_analyst.CARD_TEXT_MAX + 1),
                     '\n'.join([VERDICT] * 40) + '\n\nrest'):
            with self.subTest(body=body and body[:40]):
                self.assertEqual(ai_analyst.answer_card(body), (body, None))

    def test_reply_text_without_a_card_is_the_message(self):
        self.assertEqual(ai_analyst.reply_text('hello', None), 'hello')
        self.assertEqual(ai_analyst.reply_text('hello', {'attachments': None}), 'hello')
        self.assertEqual(ai_analyst.reply_text('hello', {'attachments': ['x', {'text': 5}, {}]}), 'hello')
        self.assertEqual(ai_analyst.reply_text(None, {}), '')


class ReconstructTests(unittest.TestCase):
    def test_a_card_reply_comes_back_as_the_whole_answer(self):
        message, attachments = ai_analyst.answer_card(BODY)
        post = _reply(message)
        post['props']['attachments'] = attachments
        state = ai_analyst.reconstruct([_user('@ai check evil.example.com'), post], BOT, 'compact', 20, '@ai')
        self.assertEqual(state.history[-1], {'role': 'assistant', 'content': BODY})

    def test_a_card_on_a_post_that_is_not_a_reply_is_not_read(self):
        post = _reply('evidence')
        post['props'][ai_analyst.PROP_KEY] = ai_analyst.PROP_EVIDENCE
        post['props']['attachments'] = [{'text': 'not the narrative'}]
        state = ai_analyst.reconstruct([_user('@ai check evil.example.com'), post], BOT, 'compact', 20, '@ai')
        self.assertEqual([turn['role'] for turn in state.history], ['user'])


class PostTests(unittest.IsolatedAsyncioTestCase):
    async def _post(self, answer, config=None):
        poster = StubPoster()
        await _handle(_analyst(FakeLLM([_answer(answer)]), poster=poster, config=config),
                      '@ai check evil.example.com')
        return _reply_post(poster)

    async def test_a_verdict_answer_is_posted_as_a_card(self):
        post = await self._post(BODY)
        self.assertEqual(post['message'],
                         '**Verdict for `evil.example.com`: MALICIOUS** -- ThreatFox lists it as LockBit C2.')
        (attachment,) = post['props']['attachments']
        self.assertEqual(attachment['color'], '#D24B4E')
        self.assertTrue(attachment['text'].startswith('ThreatFox saw it on 2026-12-01.'))
        # The offer of a hunt query is part of the answer, so it is in the card.
        self.assertIn('hunt kql', attachment['text'])
        self.assertEqual(post['props'][ai_analyst.PROP_KEY], ai_analyst.PROP_REPLY)

    async def test_an_answer_without_a_verdict_is_posted_as_text(self):
        post = await self._post('Just prose, no verdict.')
        self.assertEqual(post['message'], 'Just prose, no verdict.')
        self.assertNotIn('attachments', post['props'])

    async def test_cards_can_be_switched_off(self):
        post = await self._post(BODY, config={'cards': False})
        self.assertNotIn('attachments', post['props'])
        self.assertEqual(post['message'], post['text'])
        self.assertIn('ThreatFox saw it on 2026-12-01.', post['message'])


if __name__ == '__main__':
    unittest.main()
