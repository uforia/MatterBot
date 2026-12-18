"""An answer that opens with a verdict is posted as a card, and reads back whole."""

import unittest

import ai_analyst
from test_ai_analyst import (BOT, FakeLLM, StubPoster, _analyst, _answer, _handle, _reply, _reply_post,
                             _tool_call, _user)

VERDICT = '**Verdict for evil.example.com: MALICIOUS** -- ThreatFox lists it as LockBit C2.'
PROSE = 'ThreatFox saw it on 2026-12-01.\n\nNothing else knows it.'
BODY = f'{VERDICT}\n\n{PROSE}'


class AnswerCardTests(unittest.TestCase):
    def test_the_whole_answer_is_in_the_card_with_the_verdict_as_its_heading(self):
        message, attachments = ai_analyst.answer_card(BODY)
        self.assertEqual(message, '')
        self.assertEqual(attachments, [{
            'fallback': 'Verdict for evil.example.com: MALICIOUS -- ThreatFox lists it as LockBit C2.',
            'title': 'Verdict for evil.example.com: MALICIOUS',
            'text': 'ThreatFox lists it as LockBit C2.\n\n' + PROSE, 'color': '#D24B4E'}])

    def test_the_heading_has_no_markdown_of_its_own(self):
        attachment = ai_analyst.answer_card(LAID_OUT)[1][0]
        self.assertEqual(attachment['title'], 'Verdict for 64.176.59.221: SUSPICIOUS')
        self.assertEqual(attachment['text'], 'seven AbuseIPDB reports.')

    def test_a_verdict_without_a_reason_is_only_a_heading(self):
        attachment = ai_analyst.answer_card('**Verdict for evil.example.com: MALICIOUS**\n\n- ThreatFox: LockBit C2.')[1][0]
        self.assertEqual(attachment['title'], 'Verdict for evil.example.com: MALICIOUS')
        self.assertNotIn('text', attachment)

    def test_several_verdicts_are_the_first_lines_of_the_card(self):
        body = f'{VERDICT}\n{SUSPICIOUS}\n\nrest'
        message, attachments = ai_analyst.answer_card(body)
        self.assertEqual(message, '')
        self.assertNotIn('title', attachments[0])
        self.assertEqual(attachments[0]['text'], f'{VERDICT}\n{SUSPICIOUS}\n\nrest')

    def test_the_parts_kept_with_the_post_are_the_answer_again(self):
        for body in (BODY, f'{VERDICT}\n\n\n  indented\n\n', f'{VERDICT}\n{VERDICT}\n\nrest', LAID_OUT):
            with self.subTest(body=body):
                message, attachments = ai_analyst.answer_card(body)
                self.assertIsNotNone(attachments)
                head, rest = ai_analyst.card_parts(body)
                props = {'attachments': attachments, ai_analyst.PROP_CARD_HEAD: head, ai_analyst.PROP_CARD_TEXT: rest}
                self.assertEqual(ai_analyst.reply_text(message, props), body)

    def test_a_card_posted_before_this_is_still_read_back(self):
        # The verdict was the message; the card had the rest as its text, or kept it in ai_card_text.
        self.assertEqual(ai_analyst.reply_text(VERDICT, {'attachments': [{'text': PROSE}]}), BODY)
        self.assertEqual(ai_analyst.reply_text(SUSPICIOUS, {'attachments': [{'fields': []}],
                                                           ai_analyst.PROP_CARD_TEXT: 'kept'}), SUSPICIOUS + '\n\nkept')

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


EVIDENCE = ("- AbuseIPDB: 40% confidence, last report 2026-12-11; hostname `64.176.59.221.vultrusercontent.com`.\n"
            "- VirusTotal: 1.09% \"possibly malicious\".\n"
            "- Shodan: only SSH exposed.")
ADVICE = 'Treat it as a low-tier attacker host: block at the edge.'
HUNT = '_For an example search for this in your own environment, reply `@ai hunt kql` (or name another query language)._'
QUERIED = '_Queried `64.176.59.221`: abuseipdb \u2192 ok, virustotal \u2192 ok, threatbook \u2192 error, shodan \u2192 ok_'
SUSPICIOUS = '**Verdict for `64.176.59.221`: SUSPICIOUS** -- seven AbuseIPDB reports.'
LAID_OUT = '\n\n'.join([SUSPICIOUS, EVIDENCE, ADVICE, HUNT, QUERIED])


def _fields(body):
    return [(f['title'], f['value']) for f in ai_analyst.answer_card(body)[1][0]['fields']]


class LayoutTests(unittest.TestCase):
    """An answer with a list of evidence is laid out: a heading for each part."""

    def test_every_part_of_the_answer_has_its_own_heading(self):
        message, attachments = ai_analyst.answer_card(LAID_OUT)
        self.assertEqual(message, '')
        self.assertEqual(attachments[0]['title'], 'Verdict for 64.176.59.221: SUSPICIOUS')
        self.assertEqual(attachments[0]['color'], '#E8A317')
        self.assertEqual(_fields(LAID_OUT), [
            ('AbuseIPDB', '40% confidence, last report 2026-12-11; hostname `64.176.59.221.vultrusercontent.com`.'),
            ('VirusTotal', '1.09% "possibly malicious".'),
            ('Shodan', 'only SSH exposed.'),
            ('What to do next', ADVICE),
            ('Hunt query', HUNT[1:-1]),
            ('Sources queried', 'abuseipdb, virustotal, shodan \u00b7 **no answer:** threatbook (error)'),
        ])

    def test_a_short_value_sits_next_to_another(self):
        short = {f['title']: f['short'] for f in ai_analyst.answer_card(LAID_OUT)[1][0]['fields']}
        self.assertTrue(short['Shodan'])
        self.assertFalse(short['AbuseIPDB'])

    def test_bullets_without_a_name_are_one_evidence_field(self):
        body = f'{SUSPICIOUS}\n\nA word first.\n\n- Seven abuse reports this week.\n- AbuseIPDB: 40%.\n\n{ADVICE}'
        self.assertEqual(_fields(body), [
            ('Summary', 'A word first.'),
            ('Evidence', '- Seven abuse reports this week.\n- AbuseIPDB: 40%.'),
            ('What to do next', ADVICE)])

    def test_the_line_that_heads_the_bullets_is_their_heading(self):
        # On 2026-12-15 "What matters for us:" ended the Summary, with nothing under it (#473).
        bullets = '- Seven abuse reports this week.\n- Seen scanning SSH.'
        for lead in ('What matters for us:', '**What matters for us:**', '**What matters for us**:',
                     '### What matters for us:'):
            for gap in ('\n\n', '\n'):
                with self.subTest(lead=lead, gap=gap):
                    body = f'{SUSPICIOUS}\n\nA word first.\n\n{lead}{gap}{bullets}\n\n{ADVICE}'
                    self.assertEqual(_fields(body), [
                        ('Summary', 'A word first.'),
                        ('What matters for us', bullets),
                        ('What to do next', ADVICE)])

    def test_above_named_bullets_the_heading_is_left_out(self):
        body = f'{SUSPICIOUS}\n\nWhat matters for us:\n\n- AbuseIPDB: 40%.\n- Shodan: only SSH.'
        self.assertEqual(_fields(body), [('AbuseIPDB', '40%.'), ('Shodan', 'only SSH.')])

    def test_a_line_that_is_no_heading_stays_prose(self):
        # Too long, more than one line, or with what a heading may not hold (a mention, code).
        bullets = '- Seven abuse reports this week.'
        for lead in ('This address was reported by several sources in the last few days, as follows:',
                     'Two lines\nof prose:', 'Ask @all:', 'See `x`:', 'No colon at the end'):
            with self.subTest(lead=lead):
                self.assertEqual(_fields(f'{SUSPICIOUS}\n\n{lead}\n\n{bullets}'), [
                    ('Summary', lead), ('Evidence', bullets)])

    def test_a_bullet_that_runs_over_a_line_break_stays_one(self):
        body = f'{SUSPICIOUS}\n\n- AbuseIPDB: 40% confidence,\n  last report yesterday.\n* **Shodan:** only SSH.'
        self.assertEqual(_fields(body), [('AbuseIPDB', '40% confidence, last report yesterday.'), ('Shodan', 'only SSH.')])

    def test_go_deeper_and_incomplete_are_fields(self):
        deeper = '**Go deeper** (lookups you can run yourself):\n- `@shodan 64.176.59.221`: open ports'
        incomplete = '_Incomplete: `64.176.59.221`: threatbook (error). This read rests on fewer sources than usual._'
        body = '\n\n'.join([SUSPICIOUS, EVIDENCE, deeper, QUERIED, incomplete])
        fields = dict(_fields(body))
        self.assertEqual(fields['Go deeper'], '(lookups you can run yourself)\n- `@shodan 64.176.59.221`: open ports')
        self.assertEqual(fields['Incomplete'], '`64.176.59.221`: threatbook (error). This read rests on fewer sources than usual.')

    def test_sources_of_several_indicators_keep_their_indicator(self):
        queried = '_Queried `a.example.com`: threatfox \u2192 ok, urlhaus \u2192 ok; `b.example.com`: threatfox \u2192 timeout_'
        fields = dict(_fields('\n\n'.join([SUSPICIOUS, EVIDENCE, queried])))
        self.assertEqual(fields['Sources queried'],
                         '`a.example.com`: threatfox, urlhaus\n`b.example.com`: **no answer:** threatfox (timeout)')

    def test_a_queried_line_it_cannot_read_is_shown_as_it_is(self):
        fields = dict(_fields('\n\n'.join([SUSPICIOUS, EVIDENCE, '_Queried something else entirely_'])))
        self.assertEqual(fields['Sources queried'], 'something else entirely')

    def test_an_answer_without_a_list_keeps_its_text(self):
        attachment = ai_analyst.answer_card(BODY)[1][0]
        self.assertTrue(attachment['text'].endswith(PROSE))
        self.assertNotIn('fields', attachment)

    def test_nothing_of_the_answer_is_left_out(self):
        shown = ' '.join(value for _, value in _fields(LAID_OUT))
        for piece in ('40% confidence', 'possibly malicious', 'only SSH exposed', 'low-tier attacker host', '@ai hunt kql'):
            self.assertIn(piece, shown)

# An answer about a CVE has no verdict line (see the system prompt). This one is the
# analyst's answer to "what can you tell about cve-2026-142748 in relation to
# winhost.exe", on 2026-12-15, posted as text before cards took answers without a verdict.
CVE_SUMMARY = ("CVE-2026-142748 is a .NET Framework code-injection RCE. "
               "Nothing I could reach ties it to winhost.exe.")
CVE_EVIDENCE = (
    "- EUVD (EUVD-2026-149816): improper control of code generation in .NET Framework, unauthenticated "
    "attacker executes code over a network. CVSS 9.8, published 8 Dec, last updated 14 Dec.\n"
    "- EPSS 99.99% \u2014 exploitation is expected imminently; treat this as patch-now.\n"
    "- winhost.exe is the .NET/IIS host process, so a .NET Framework RCE is plausibly reachable "
    "through it \u2014 but that's my inference, not evidence.")
CVE_NEXT = 'Next: patch .NET Framework on IIS hosts and hunt for winhost.exe/w3wp spawning unusual children.'
CVE_QUERIED = '_Queried `CVE-2026-142748`: euvd \u2192 ok, vulncheck \u2192 not configured, variot \u2192 ok_'
CVE_BODY = '\n\n'.join([CVE_SUMMARY, CVE_EVIDENCE, CVE_NEXT, CVE_QUERIED])


class NoVerdictCardTests(unittest.TestCase):
    def test_an_answer_on_a_cve_with_evidence_is_a_card_without_a_heading(self):
        message, attachments = ai_analyst.answer_card(CVE_BODY)
        self.assertEqual(message, '')
        (attachment,) = attachments
        self.assertEqual(set(attachment), {'fallback', 'fields'})
        self.assertEqual(attachment['fallback'], CVE_SUMMARY)
        self.assertEqual([(f['title'], f['value']) for f in attachment['fields']], [
            ('Summary', CVE_SUMMARY),
            ('Evidence', CVE_EVIDENCE),
            ('What to do next', CVE_NEXT),
            ('Sources queried', 'euvd, variot \u00b7 **no answer:** vulncheck (not configured)'),
        ])

    def test_without_lookups_or_without_a_list_it_stays_text(self):
        for body in ('\n\n'.join([CVE_SUMMARY, CVE_EVIDENCE, CVE_NEXT]),
                     '\n\n'.join([CVE_SUMMARY, CVE_NEXT, CVE_QUERIED]),
                     '\n\n'.join(['x' * (ai_analyst.CARD_HEAD_MAX + 1), CVE_EVIDENCE, CVE_QUERIED]),
                     '\n\n'.join([CVE_SUMMARY, CVE_EVIDENCE + 'x' * ai_analyst.CARD_TEXT_MAX, CVE_QUERIED])):
            with self.subTest(body=body[:60]):
                self.assertEqual(ai_analyst.answer_card(body), (body, None))

    def test_a_verdict_further_down_gives_it_its_colour(self):
        body = '\n\n'.join(['Two indicators, one of them bad.', VERDICT, '- ThreatFox: LockBit C2.', CVE_QUERIED])
        attachment = ai_analyst.answer_card(body)[1][0]
        self.assertEqual(attachment['color'], '#D24B4E')
        self.assertNotIn('title', attachment)

    def test_it_comes_back_as_the_whole_answer(self):
        message, attachments = ai_analyst.answer_card(CVE_BODY)
        post = _reply(message)
        post['props']['attachments'] = attachments
        post['props'][ai_analyst.PROP_CARD_HEAD], post['props'][ai_analyst.PROP_CARD_TEXT] = ai_analyst.card_parts(CVE_BODY)
        state = ai_analyst.reconstruct([_user('@ai what about CVE-2026-142748'), post], BOT, 'compact', 20, '@ai')
        self.assertEqual(state.history[-1], {'role': 'assistant', 'content': CVE_BODY})


class ReconstructTests(unittest.TestCase):
    def test_a_laid_out_card_comes_back_as_the_whole_answer(self):
        message, attachments = ai_analyst.answer_card(LAID_OUT)
        post = _reply(message)
        post['props']['attachments'] = attachments
        post['props'][ai_analyst.PROP_CARD_HEAD], post['props'][ai_analyst.PROP_CARD_TEXT] = ai_analyst.card_parts(LAID_OUT)
        state = ai_analyst.reconstruct([_user('@ai check 64.176.59.221'), post], BOT, 'compact', 20, '@ai')
        self.assertEqual(state.history[-1], {'role': 'assistant', 'content': LAID_OUT})

    def test_a_card_reply_comes_back_as_the_whole_answer(self):
        message, attachments = ai_analyst.answer_card(BODY)
        post = _reply(message)
        post['props']['attachments'] = attachments
        post['props'][ai_analyst.PROP_CARD_HEAD], post['props'][ai_analyst.PROP_CARD_TEXT] = ai_analyst.card_parts(BODY)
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
        self.assertEqual(post['message'], '')
        (attachment,) = post['props']['attachments']
        self.assertEqual(attachment['color'], '#D24B4E')
        self.assertEqual(attachment['title'], 'Verdict for evil.example.com: MALICIOUS')
        self.assertTrue(attachment['text'].startswith('ThreatFox lists it as LockBit C2.\n\nThreatFox saw it on 2026-12-01.'))
        self.assertEqual(post['props'][ai_analyst.PROP_CARD_HEAD],
                         '**Verdict for `evil.example.com`: MALICIOUS** -- ThreatFox lists it as LockBit C2.')
        # The offer of a hunt query is part of the answer, so it is in the card.
        self.assertIn('hunt kql', attachment['text'])
        self.assertEqual(post['props'][ai_analyst.PROP_KEY], ai_analyst.PROP_REPLY)

    async def test_an_answer_with_evidence_is_posted_laid_out_and_keeps_its_text(self):
        answer = ('**Verdict for evil.example.com: MALICIOUS** -- ThreatFox lists it as LockBit C2.\n\n'
                  '- ThreatFox: LockBit C2, seen 2026-12-01.\n- URLhaus: no record.\n\nBlock it.')
        post = await self._post(answer)
        (attachment,) = post['props']['attachments']
        self.assertEqual(attachment['text'], 'ThreatFox lists it as LockBit C2.')
        titles = [field['title'] for field in attachment['fields']]
        self.assertEqual(titles[:3], ['ThreatFox', 'URLhaus', 'What to do next'])
        self.assertIn('Hunt query', titles)
        # What a later turn reads back is the answer as it was written, not the fields.
        kept = post['props'][ai_analyst.PROP_CARD_TEXT]
        self.assertIn('- ThreatFox: LockBit C2, seen 2026-12-01.\n- URLhaus: no record.\n\nBlock it.', kept)
        self.assertEqual(ai_analyst.reply_text(post['message'], post['props']),
                         post['props'][ai_analyst.PROP_CARD_HEAD] + '\n\n' + kept)

    async def test_a_card_without_fields_keeps_its_text_too(self):
        post = await self._post(BODY)
        self.assertTrue(post['props'][ai_analyst.PROP_CARD_TEXT].startswith('ThreatFox saw it on 2026-12-01.'))

    def assertNoCard(self, post):
        # The one attachment a plain answer may have is the line on what it cost
        # (tests/test_ai_cost.py): a footer, with nothing of the answer in it.
        for attachment in post['props'].get('attachments') or []:
            self.assertEqual(set(attachment), {'fallback', 'footer'})
        self.assertNotIn(ai_analyst.PROP_CARD_HEAD, post['props'])
        self.assertNotIn(ai_analyst.PROP_CARD_TEXT, post['props'])

    async def test_an_answer_without_a_verdict_is_posted_as_text(self):
        post = await self._post('Just prose, no verdict.')
        self.assertEqual(post['message'], 'Just prose, no verdict.')
        self.assertNoCard(post)

    async def test_an_answer_without_a_verdict_that_rests_on_lookups_is_posted_as_a_card(self):
        poster = StubPoster()
        registry = {'euvd': {'binds': ['@euvd'], 'accepts': ['cve'],
                             'help': {'DEFAULT': {'desc': 'Look a CVE up in the EUVD.'}}, 'aitool': True}}
        llm = FakeLLM([_tool_call('euvd', 'CVE-2026-142748'),
                       _answer('\n\n'.join([CVE_SUMMARY, CVE_EVIDENCE, CVE_NEXT]))])
        await _handle(_analyst(llm, poster=poster, registry=registry), '@ai what about CVE-2026-142748')
        post = _reply_post(poster)
        self.assertEqual(post['message'], '')
        (attachment,) = post['props']['attachments']
        self.assertNotIn('title', attachment)
        self.assertNotIn('color', attachment)
        fields = {field['title']: field['value'] for field in attachment['fields']}
        self.assertEqual(list(fields), ['Summary', 'Evidence', 'What to do next', 'Sources queried'])
        self.assertEqual(fields['Sources queried'], 'euvd')
        # A later turn reads back the answer as it was written, with the bot's Queried line.
        whole = ai_analyst.reply_text(post['message'], post['props'])
        self.assertTrue(whole.endswith('_Queried `CVE-2026-142748`: euvd \u2192 ok_'))
        self.assertIn('- EPSS 99.99%', whole)

    async def test_cards_can_be_switched_off(self):
        post = await self._post(BODY, config={'cards': False})
        self.assertNoCard(post)
        self.assertEqual(post['message'], post['text'])
        self.assertIn('ThreatFox saw it on 2026-12-01.', post['message'])


if __name__ == '__main__':
    unittest.main()
