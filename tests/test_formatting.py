import unittest

from matterbot_formatting import (
    defang_ioc,
    format_scalar,
    safe_markdown_cell,
    sanitize_block,
    sanitize_blockquote,
    sanitize_heading_echo,
    sanitize_inline,
    sanitize_prose,
)

ZWSP = chr(0x200B)


class DefangIocTests(unittest.TestCase):
    def test_defangs_domain_name(self):
        self.assertEqual("example[.]com", defang_ioc("example.com", "domain-name"))

    def test_defangs_ipv4(self):
        self.assertEqual("1[.]2.3.4", defang_ioc("1.2.3.4", "ipv4-addr"))

    def test_defangs_url_scheme_and_first_dot(self):
        self.assertEqual("hxxps://example[.]com/a", defang_ioc("https://example.com/a", "url"))

    def test_unknown_type_passes_through_as_string(self):
        self.assertEqual("example.com", defang_ioc("example.com", "x-example"))

    def test_none_becomes_empty_string(self):
        self.assertEqual("", defang_ioc(None, "domain-name"))


class MarkdownFormattingTests(unittest.TestCase):
    def test_safe_markdown_cell_escapes_table_delimiter(self):
        self.assertEqual("a\\|b", safe_markdown_cell("a|b"))

    def test_safe_markdown_cell_collapses_newlines(self):
        self.assertEqual("a b", safe_markdown_cell("a\nb"))

    def test_safe_markdown_cell_handles_none(self):
        self.assertEqual("", safe_markdown_cell(None))

    def test_format_scalar_wraps_values_in_backticks(self):
        self.assertEqual("`abc`", format_scalar("abc"))

    def test_format_scalar_empty_value_is_dash(self):
        self.assertEqual("-", format_scalar(""))

    def test_format_scalar_defangs_before_formatting(self):
        self.assertEqual("`example[.]com`", format_scalar("example.com", "domain-name"))


class SanitizeInlineTests(unittest.TestCase):
    def test_strips_backticks_so_inline_wrap_cannot_break(self):
        self.assertEqual("abc", sanitize_inline("a`b`c"))

    def test_collapses_newlines(self):
        self.assertEqual("a b", sanitize_inline("a\nb"))

    def test_none_becomes_empty_string(self):
        self.assertEqual("", sanitize_inline(None))

    def test_benign_text_unchanged(self):
        self.assertEqual("hello world", sanitize_inline("hello world"))


class SanitizeBlockTests(unittest.TestCase):
    def test_neutralizes_fence_breakout(self):
        out = sanitize_block("```py\nevil\n```")
        self.assertNotIn("```", out)

    def test_preserves_visible_backtick_count(self):
        self.assertEqual(3, sanitize_block("```").count("`"))

    def test_single_backtick_unchanged(self):
        self.assertEqual("a`b", sanitize_block("a`b"))

    def test_none_becomes_empty_string(self):
        self.assertEqual("", sanitize_block(None))


class SanitizeBlockquoteTests(unittest.TestCase):
    def test_escapes_leading_gt(self):
        self.assertEqual("\\> forged quote", sanitize_blockquote("> forged quote"))

    def test_escapes_leading_gt_per_line(self):
        self.assertEqual("a\n\\> b", sanitize_blockquote("a\n> b"))

    def test_preserves_indent_before_escaped_gt(self):
        self.assertEqual("  \\> x", sanitize_blockquote("  > x"))

    def test_benign_text_unchanged(self):
        self.assertEqual("not a quote", sanitize_blockquote("not a quote"))

    def test_none_becomes_empty_string(self):
        self.assertEqual("", sanitize_blockquote(None))


class SanitizeHeadingEchoTests(unittest.TestCase):
    def test_escapes_leading_hash(self):
        self.assertEqual("\\# forged heading", sanitize_heading_echo("# forged heading"))

    def test_escapes_leading_gt(self):
        self.assertEqual("\\> forged", sanitize_heading_echo("> forged"))

    def test_collapses_newlines_to_single_line(self):
        self.assertEqual("a b", sanitize_heading_echo("a\nb"))

    def test_benign_text_unchanged(self):
        self.assertEqual("query result", sanitize_heading_echo("query result"))

    def test_none_becomes_empty_string(self):
        self.assertEqual("", sanitize_heading_echo(None))


class SanitizeProseTests(unittest.TestCase):
    """Text a model wrote, quoting an attacker: it mentions no one, links nowhere, reads the same.

    Checked beyond these cases against Mattermost itself: its server's Markdown
    parser and mention scan, and its web app's marked (see the PR for #430).
    """

    def test_a_mention_notifies_no_one_and_looks_the_same(self):
        for text in ("@all", "@here", "@channel", "hi @alice.", "(@all)", ".@all", "_@all", "@_"):
            out = sanitize_prose(text)
            self.assertNotEqual(text, out, text)
            self.assertEqual(text, out.replace(ZWSP, ""), text)

    def test_an_at_after_a_letter_or_digit_is_no_mention_and_stays(self):
        self.assertEqual("x@all and 2@here", sanitize_prose("x@all and 2@here"))

    def test_a_word_mattermost_would_link_goes_into_a_code_span(self):
        cases = {
            "see https://evil.example/p.": "see `https://evil.example/p`.",
            "(www2.evil.example)": "(`www2.evil.example`)",
            "call tel:+15551234": "call `tel:+15551234`",
            "evil.com/x": "`evil.com/x`",
            "mail a@evil.example": "mail `a@evil.example`",
            "<https://evil.example/a>": "&lt;`https://evil.example/a`>",
            "[here](https://evil.example/p)": f"{ZWSP}[`here`]{ZWSP}`(https://evil.example/p`)",
        }
        for text, expected in cases.items():
            self.assertEqual(expected, sanitize_prose(text), text)

    def test_link_syntax_links_nothing_and_looks_the_same(self):
        for text in ("[here](/reset)", "![x](evil.png)", "[1]: /login", "&#64;all"):
            out = sanitize_prose(text)
            self.assertNotEqual(text, out, text)
            self.assertEqual(text, out.replace(ZWSP, ""), text)

    def test_a_tag_or_autolink_cannot_start(self):
        self.assertEqual("&lt;b>x&lt;/b> &lt;!-- y -->", sanitize_prose("<b>x</b> <!-- y -->"))

    def test_code_mattermost_reads_as_code_stays_as_written(self):
        for text in ("Not `@all` but `a@b`.",
                     "```kql\nT | where @timestamp > ago(1d) // https://evil.example/@here\n```",
                     "```\n[x](https://evil.example)\n```\nthen"):
            self.assertEqual(text, sanitize_prose(text), text)

    def test_code_mattermost_may_not_read_as_code_is_text(self):
        # Each would hide a mention from a check that trusted every backtick.
        cases = {
            "x ```@all": f"x @{ZWSP}all",                            # not closed, mid-line
            "   ```\n@all\n   ```": f"   \n@{ZWSP}all\n   ",        # indented: a list item's
            "````\n@all\n````": f"\n@{ZWSP}all\n",                 # four backticks
            "```\n```~\n@all\n```": f"\n~\n@{ZWSP}all\n",           # marked ends it at ```~
            "```a~b\n@all\n```": f"a~b\n@{ZWSP}all\n",            # marked opens none at a~b
            "```\n```  `\n@all\n```": f"\n  \n@{ZWSP}all\n",       # the server ends it at ```  `
            "\\`@all`": f"\\@{ZWSP}all",                           # an escaped backtick
        }
        for text, expected in cases.items():
            self.assertEqual(expected, sanitize_prose(text), text)

    def test_a_fence_of_tildes_is_broken_so_the_block_after_it_is_code(self):
        text = "~~~\n```\n~~~\n@all\n```"
        self.assertEqual(f"~{ZWSP}~~\n\n\n```\n~~~\n@all\n```", sanitize_prose(text))

    def test_a_block_after_text_gets_two_blank_lines_before_it(self):
        # In the web app, the empty item "- " would take the block's first line, and
        # the rest would be text: p:pr a link. Markdown shows two blank lines as one.
        cases = {
            "- \n```\n\np:pr\n```": "- \n\n\n```\n\np:pr\n```",
            "> x\n```\n@all\n```": "> x\n\n\n```\n@all\n```",
            "Query:\n\n```kql\nT\n```": "Query:\n\n\n```kql\nT\n```",
            "a\n\n\n\n```\nb\n```": "a\n\n\n\n```\nb\n```",
            "```\nb\n```\n```\nc\n```": "```\nb\n```\n\n\n```\nc\n```",
            # A [ starting a line would begin a link reference definition up to the ]: there.
            "[\n```]::r\nl:+1\n```": f"{ZWSP}[\n\n\n```]::r\nl:+1\n```",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(expected, sanitize_prose(text))

    def test_a_span_is_cut_where_the_web_app_could_end_it(self):
        # marked ends emphasis, a strike or a formula begun before a span at these, a
        # table row splits it at a pipe, and a link's text can end at a ].
        cases = {
            "`https://evil.example/a_b*c`": "`https://evil.example/a`_`b`*`c`",
            "`x|y`": "`x`|`y`",
            "`a~~b`": "`a`~~`b`",
            "`a$b`": "`a`$`b`",
            "`a](b`": f"`a`]{ZWSP}`(b`",
            "`_x`": f"{ZWSP}_`x`",
            "` `": "` `",
            "`a~b`": "`a~b`",
        }
        for text, expected in cases.items():
            self.assertEqual(expected, sanitize_prose(text), text)

    def test_an_ordinary_answer_reads_the_same(self):
        text = ("**Verdict for `192.0.2.1`: MALICIOUS** -- ThreatFox ties it to Emotet C2.\n\n"
                "- AbuseIPDB: 97% confidence, 1,204 reports\n- First seen 2026-12-01\n\n"
                "> Quoted from the report.\n\n## Next\nBlock `192.0.2.1` at the edge.")
        self.assertEqual(text, sanitize_prose(text))

    def test_line_endings_become_line_feeds(self):
        self.assertEqual("a\nb\nc", sanitize_prose("a\r\nb\rc"))

    def test_text_is_read_as_the_web_app_reads_it(self):
        # marked ends a line at U+2424 and reads a no-break space as a space. Either
        # would end the block early there, and the link after it would be live.
        cases = {
            "```\nfoo\u2424```\nhttps://evil.example/x\n```": "```\nfoo\n```\n`https://evil.example/x`\n",
            "```\nfoo\n\u00a0```\nhttps://evil.example/x\n```": "\nfoo\n \n`https://evil.example/x`\n",
            "a\tb": "a    b",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(expected, sanitize_prose(text))

    def test_none_becomes_empty_string(self):
        self.assertEqual("", sanitize_prose(None))


if __name__ == "__main__":
    unittest.main()
