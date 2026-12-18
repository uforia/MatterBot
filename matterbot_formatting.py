"""Shared formatting helpers for MatterBot output.

The structured renderer (matterbot_structured.py, docs/structured-output.md)
uses the defanging here. The helpers are dependency-free and can also be
adopted directly by modules that render their own Markdown.

The ``sanitize_*`` helpers neutralize Markdown-injection vectors in
attacker-influenced upstream feed content before it is rendered into a
Mattermost message. They centralize escaping logic that was previously
re-implemented inline across ``commands/**``.
"""

import re

# Zero-width space: interposed between adjacent backticks so a run cannot close
# a ``` code fence, while keeping the visible backtick count intact.
_ZWSP = chr(0x200B)


def defang_ioc(value, stixtype=None):
    """Return a safely defanged IOC string for known semantic types.

    Only the first dot is replaced, to preserve readability. Unknown types are
    returned unchanged as strings.
    """
    if value is None:
        return ""

    text = str(value)
    if stixtype in ("ipv4-addr", "ipv6-addr", "domain-name"):
        return text.replace(".", "[.]", 1)
    if stixtype == "url":
        if text.startswith("https"):
            text = "hxxps" + text[5:]
        elif text.startswith("http"):
            text = "hxxp" + text[4:]
        return text.replace(".", "[.]", 1)
    return text


def safe_markdown_cell(value):
    """Return text safe to place inside a Markdown table cell."""
    if value is None:
        return ""
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def format_scalar(value, stixtype=None):
    """Format a scalar value for Mattermost Markdown output."""
    text = safe_markdown_cell(defang_ioc(value, stixtype))
    if not text:
        return "-"
    return f"`{text}`"


def sanitize_inline(value):
    """Return text safe to place inside inline-code (single-backtick) wrapping.

    Strips backticks so upstream content cannot break out of the wrapper, and
    collapses newlines so the text stays on one line.
    """
    if value is None:
        return ""
    return str(value).replace("`", "").replace("\r", " ").replace("\n", " ")


def sanitize_block(value):
    """Return text safe to embed inside a fenced (```) code block.

    Interposes a zero-width space between adjacent backticks so no run of
    backticks in the content can close the surrounding fence. The visible
    backtick count is preserved.
    """
    if value is None:
        return ""
    return re.sub(r"`(?=`)", "`" + _ZWSP, str(value))


def sanitize_blockquote(value):
    """Escape a leading ``>`` on each line so upstream text cannot forge a
    blockquote. Leading indentation is preserved."""
    if value is None:
        return ""
    out = []
    for line in str(value).split("\n"):
        stripped = line.lstrip(" ")
        if stripped.startswith(">"):
            indent = line[: len(line) - len(stripped)]
            out.append(indent + "\\" + stripped)
        else:
            out.append(line)
    return "\n".join(out)


def sanitize_heading_echo(value):
    """Return a single-line value safe to echo into a heading.

    Collapses newlines and escapes a leading ``#`` or ``>`` so an echoed user
    query cannot forge a heading or blockquote.
    """
    if value is None:
        return ""
    text = str(value).replace("\r", " ").replace("\n", " ")
    stripped = text.lstrip(" ")
    if stripped[:1] in ("#", ">"):
        indent = text[: len(text) - len(stripped)]
        return indent + "\\" + stripped
    return text


# Code that Mattermost reads as code wherever it stands, on its server and in its
# web app alike, so what is in it can be left as written: the server looks for
# mentions in a post's text only after it parses the Markdown (app/notification.go,
# getExplicitMentions), and a link in code is not a link. Any other backtick goes.
# - A block: a line of exactly three backticks at the left margin, with at most a
#   word (the language) after them, then lines none of which could close it, then a
#   line of exactly three backticks. The web app's marked also closes a block at
#   three backticks followed by tildes, and opens none for a word with a ~ in it.
#   The server closes one at three backticks followed by any more with spaces
#   around them, "``` `" too (markdown/fenced_code.go).
# - A span: one backtick, then neither a backtick nor a line break, then one backtick.
_PROSE_CODE_RE = re.compile(
    r"^```[^`~\s|]* *\n(?:(?! {0,3}(?:`{3,}[`~]*[ \t]*|```[^\S\n]*`*[^\S\n]*)$)[^\n]*\n)*?``` *$"
    r"|(?<![`\\])`[^`\n]+`(?!`)",
    re.M,
)
# In a span, marked still ends emphasis, a strike or an inline formula (when the
# server allows those) begun before it, and a table splits it at a pipe: the rest
# of the span would then be text. Where two spans meet, its link rule can also
# end a link's text at a ] in the second. What can end one goes between spans
# instead: a * or _ (marked ends emphasis at either in places CommonMark would
# not), two ~, a $, a pipe and a ] (with a zero-width space after it, as in prose).
_SPAN_SPLIT_RE = re.compile(r"([*_]+|~~+|[$|\]]+)")
_PROSE_WORD_RE = re.compile(r"\S+")
# What Mattermost's web app makes a link of (the url rule of its marked), and an
# e-mail address: a scheme and what follows it (tel:+1 as much as https://), www.,
# www2. and the like, and a domain name followed by a path.
_LINK_RE = re.compile(
    r"[A-Za-z][A-Za-z0-9.+-]*:(?:/|[^\W_]|[%+])|www\d{0,3}\.|\.[^\W\d_]{2,4}/"
    r"|[A-Za-z0-9._%+-]@[A-Za-z0-9-]+\.[A-Za-z0-9]"
)
# What would start a mention (an @ after no letter or digit), an entity (&#64; is
# an @), a link or a link reference definition, or a fence of tildes: a zero-width
# space after it breaks it. A < is written &lt;, which looks the same: the web app's
# marked makes a link of <...@...> and <...:/...> with anything but a space in it.
_PROSE_BREAK_RE = re.compile(r"(?<![A-Za-z0-9])@(?=[\w.-])|&(?=#?\w+;)|\](?=[(:])|^~(?=~~)|<")
_OPENERS, _CLOSERS = "(<[\"'*_", ".,;:!?)>]\"'*_"
# A [ that starts a line: marked reads it as a link reference definition, whose label
# runs on over blank lines up to a ]: as far off as a code block's first line.
_LINE_BRACKET_RE = re.compile(r"^( *)\[", re.M)


def sanitize_prose(value):
    """Return prose safe to post as Markdown: it can neither mention anyone nor link anywhere.

    For text a model wrote, which may quote what an attacker controls (a WHOIS
    field, a page title). A word Mattermost could make a link of (a URL, a www.
    address, a domain name with a path, an e-mail address) goes into a code span,
    where Mattermost neither links nor notifies. A zero-width space breaks every
    other mention, inline link, image, link reference definition and entity, and
    every fence of tildes, and a < is written &lt;, so it starts no autolink or
    HTML tag: none of this changes what the text looks like. The code the text
    already has stays as written where Mattermost is sure to read it as code (see
    _PROSE_CODE_RE). Any other backtick is taken out, so none can pair with the
    spans added here, and a span is cut where a character in it could end what
    began before it (see _SPAN_SPLIT_RE). Mattermost still notifies a user whose
    own mention keywords (a first name) the text uses.
    """
    if value is None:
        return ""
    # First what the web app's marked does to a post before it reads it (Lexer.lex):
    # it ends a line at U+2424 too, and reads a tab as four spaces and a no-break
    # space as a space. A line it would read as a closing fence is one here as well.
    text = (str(value).replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
            .replace("\u00a0", " ").replace("\u2424", "\n"))
    out, pos = [], 0
    for match in _PROSE_CODE_RE.finditer(text):
        out.append(_prose(text[pos:match.start()]))
        code = match.group(0)
        if code.startswith("```"):
            # marked's list and quote rules run on to the next blank line: a line
            # just before the block ("- ", "> x") would take its first line, and the
            # rest would no longer be code. Two blank lines end both rules (an empty
            # "- " takes one); Markdown shows them as one.
            before = "".join(out)
            if before:
                out.append("\n" * (3 - min(3, len(before) - len(before.rstrip("\n")))))
            out.append(code)
        else:
            out.append(_code_span(code[1:-1]))
        pos = match.end()
    out.append(_prose(text[pos:]))
    return "".join(out)


def _prose(text):
    text = _PROSE_WORD_RE.sub(_prose_word, text.replace("`", ""))
    return _LINE_BRACKET_RE.sub(lambda match: match.group(1) + _ZWSP + "[", text)


def _prose_word(match):
    word = match.group(0)
    if _LINK_RE.search(word):
        core = word.lstrip(_OPENERS)
        lead = word[: len(word) - len(core)]
        link = core.rstrip(_CLOSERS)
        return f"{lead.replace('<', '&lt;')}{_code_span(link)}{core[len(link):]}"
    return _PROSE_BREAK_RE.sub(_prose_break, word)


def _code_span(content):
    """`content` in code spans that nothing outside them can end early."""
    out = []
    for i, piece in enumerate(_SPAN_SPLIT_RE.split(content)):
        if i == 1 and content.startswith("_"):
            # Out of the span, a leading _ would join an @ just before it: @_ is
            # a mention of the user _.
            out.append(_ZWSP + piece)
        elif i % 2:
            out.append(piece.replace("]", "]" + _ZWSP))
        elif not piece:
            continue
        else:
            out.append(f"`{piece}`")
    return "".join(out)


def _prose_break(match):
    return "&lt;" if match.group(0) == "<" else match.group(0) + _ZWSP
