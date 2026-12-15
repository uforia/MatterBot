#!/usr/bin/env python3
"""Where a command module puts a value into its Markdown, and whether it is escaped there (#430).

A command module builds the message it posts from text it got from an API. That
text can end a code span early, close a code block, start a quote or a heading,
add a table cell, or post a mention or a link. This script reads every
`commands/*/command.py` (AST only: nothing is imported or run) and lists each
place where a value goes into a string the module builds:

- an f-string, a `+` of strings, `'...' % (...)` and `'...'.format(...)`
- the context the value lands in, from the text before it in the same string:
  `code` (between single backticks), `fence` (in a ``` block), `cell` (in a
  table row), `quote` (a line starting with `>`), `heading` (a line starting
  with `#`), `link-text`, `link-url`, or `plain`
- what the value goes through first: a helper from matterbot_formatting, the
  module's own escaping function, or `.replace()` calls, and which characters
  those take out

A site is reported when it needs something it does not get:

- `breakout`: inside a code span or a code block, and a backtick (or a run of
  three), or a newline in a table, is not taken out. The value can end the
  span and write Markdown of its own.
- `exposed`: outside a code span or a block. Text there is Markdown: an API
  value can post a mention or a link. Numbers and the module's own constants
  are not reported, and neither is text whose every value is in a code span it
  cannot leave (with a backtick, a pipe and a newline taken out): an f-string
  such as `` f"`{_cell(v)}`" ``, either branch of an `if` or an `or` when both
  are, a join of such items, and a call to a module function that only returns
  such text (a `_code()`). A slice of it is still reported, as it can cut off
  the closing backtick, and so is a link address, where a code span is no help.

It cannot tell an API's text from a user's query or a value the module made
itself, and it does not follow a string across statements (a block opened in
one `append` and closed in another). It is a list to read, not a verdict:
tests/test_command_output_safety.py judges a module on a recorded answer.

    python3 render_audit.py                  # a summary per module
    python3 render_audit.py --module apivoid # every site of one module
    python3 render_audit.py --json           # everything, for a script
"""

import argparse
import ast
import json
import re
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

BACKTICK, PIPE, NEWLINE, FENCE, QUOTE, HASH = '`', '|', '\n', '```', '>', '#'

# What each shared helper takes out (matterbot_formatting.py).
HELPERS = {
    'sanitize_inline': {BACKTICK, NEWLINE},
    'sanitize_block': {FENCE},
    'sanitize_blockquote': {QUOTE},
    'sanitize_heading_echo': {NEWLINE, HASH, QUOTE},
    'safe_markdown_cell': {PIPE, NEWLINE},
}

# What a context needs taken out of a value, for the value to stay in it.
NEEDS = {
    'code': {BACKTICK, NEWLINE},
    'code-cell': {BACKTICK, PIPE, NEWLINE},
    'fence': {FENCE},
}
INSIDE = set(NEEDS)

# Calls whose result is a number or a name the module chose, never an API's text.
NOT_TEXT = {'len', 'int', 'float', 'round', 'sum', 'min', 'max', 'abs', 'bool', 'hex', 'id'}
NUMERIC_SPEC = re.compile(r'[,_]?(\.\d+)?[bdeEfFgGnoxX%]$')

# Strings that never reach a message: logs, requests, patterns, paths.
NOT_POSTED = {'debug', 'info', 'warning', 'warn', 'error', 'exception', 'critical', 'log', 'print',
              'get', 'post', 'put', 'delete', 'head', 'request', 'urlopen', 'Request',
              'compile', 'match', 'search', 'fullmatch', 'findall', 'sub', 'split',
              'open', 'Path', 'join_path', 'startswith', 'endswith', 'encode', 'b64encode', 'hexdigest',
              'quote', 'quote_plus', 'urlencode', 'sha256', 'md5', 'sha1'}


def _name(func):
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _taken_out(pattern):
    """The characters a replace() or re.sub() pattern removes."""
    out = set()
    if BACKTICK in pattern:
        out.add(BACKTICK)
    if PIPE in pattern:
        out.add(PIPE)
    if '\n' in pattern or '\\n' in pattern or '\\s' in pattern or '\r' in pattern:
        out.add(NEWLINE)
    if pattern.startswith(QUOTE) or '^>' in pattern or '\\>' in pattern:
        out.add(QUOTE)
    if pattern.startswith(HASH) or '^#' in pattern:
        out.add(HASH)
    return out


def _assignments(scope, value_of):
    """{name: what was taken out} for the names a scope assigns an escaped value to."""
    assigned = {}
    for node in ast.walk(scope):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            caps = value_of(node.value, assigned)
            if caps:
                assigned[node.targets[0].id] = caps
    return assigned


class Escapers:
    """What each function of a module takes out of the value it is given."""

    def __init__(self, tree):
        self.functions = {node.name: node for node in ast.walk(tree)
                          if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
        # Patterns compiled once at the top of the module: NAME = re.compile('...').
        self.patterns = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                    and isinstance(node.value, ast.Call) and _name(node.value.func) == 'compile' \
                    and node.value.args and isinstance(node.value.args[0], ast.Constant):
                self.patterns[node.targets[0].id] = str(node.value.args[0].value)
        self.caps = dict(HELPERS)
        # Until nothing changes: an escaper can call another.
        changed = True
        while changed:
            changed = False
            for name, node in self.functions.items():
                if name in HELPERS:
                    continue
                returns = [n.value for n in ast.walk(node) if isinstance(n, ast.Return) and n.value is not None]
                if not returns or len(node.body) > 12:
                    continue
                assigned = _assignments(node, self.of)
                found = set.intersection(*(self.of(value, assigned) for value in returns))
                if found and found != self.caps.get(name):
                    self.caps[name] = found
                    changed = True
        # The functions that only return text with every value in a code span (a `_code()`).
        self.spans = set()
        changed = True
        while changed:
            changed = False
            for name, node in self.functions.items():
                returns = [n.value for n in ast.walk(node) if isinstance(n, ast.Return) and n.value is not None]
                if name in self.spans or not returns:
                    continue
                assigned = _assignments(node, self.of)
                named = self.named(node, assigned)
                if all(self.spanned(value, assigned, named) for value in returns):
                    self.spans.add(name)
                    changed = True

    def spanned(self, expr, assigned, named):
        """Whether `expr` is text with every value in it inside a code span it cannot leave.

        A literal is the module's own text. Any other value must sit between backticks with a
        backtick, a pipe and a newline taken out (what a code span in a table cell needs), or be
        spanned itself. `named` holds the names a scope gives only spanned text ('text') or a
        list of it ('list'). A slice of spanned text is not spanned: it can cut off a backtick.
        """
        if isinstance(expr, ast.Constant):
            # The module's own words; a lone backtick or a fence in them would open a span of their own.
            return isinstance(expr.value, str) and FENCE not in expr.value and expr.value.count(BACKTICK) % 2 == 0
        if isinstance(expr, ast.Name):
            return named.get(expr.id) == 'text'
        if isinstance(expr, ast.IfExp):
            return self.spanned(expr.body, assigned, named) and self.spanned(expr.orelse, assigned, named)
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
            return all(self.spanned(value, assigned, named) for value in expr.values)
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Name) and expr.func.id in self.spans:
                return True
            # ', '.join(items): the separator is the module's, so it is spanned when every item is.
            if _name(expr.func) == 'join' and isinstance(expr.func, ast.Attribute) and \
                    isinstance(expr.func.value, ast.Constant) and len(expr.args) == 1:
                separator = expr.func.value.value
                return isinstance(separator, str) and BACKTICK not in separator and \
                    self.items_spanned(expr.args[0], assigned, named)
            return False
        parts = _parts(expr)
        if parts is None:
            return False
        before = ''
        for part in parts:
            if isinstance(part, str):
                before += part
                continue
            value, spec = part
            context = _context(before)
            before += '\x00'
            if _not_text(value) or NUMERIC_SPEC.search(spec or ''):
                continue
            if context in ('code', 'code-cell'):
                if NEEDS['code-cell'] - self.of(value, assigned):
                    return False
            elif not self.spanned(value, assigned, named):
                return False
        # Every span it opens, it closes; and no two touch: `a``b` is one run of two backticks.
        return FENCE not in before and before.count(BACKTICK) % 2 == 0 and BACKTICK * 2 not in before

    def items_spanned(self, items, assigned, named):
        """Whether every item of a list, a comprehension or a slice of a list is spanned text."""
        if isinstance(items, (ast.GeneratorExp, ast.ListComp)):
            return self.spanned(items.elt, assigned, named)
        if isinstance(items, ast.List):
            return all(self.spanned(item, assigned, named) for item in items.elts)
        if isinstance(items, ast.Subscript) and isinstance(items.slice, ast.Slice):
            items = items.value
        return isinstance(items, ast.Name) and named.get(items.id) == 'list'

    def named(self, scope, assigned):
        """{name: 'text' or 'list'} for the names a scope only ever gives spanned text, or a list of it.

        A list counts when all it is given (`.append`, `.insert`, `.extend`, `+=`) is spanned,
        and it is never handed on (aliased, passed to a call that may change it, or assigned an item).
        A function's own parameters never count: their value comes from its caller.
        """
        writes = {}

        def write(name, kind, value=None):
            writes.setdefault(name, []).append((kind, value))

        parents = {id(child): node for node in ast.walk(scope) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(scope):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                arguments = node.args
                for arg in arguments.posonlyargs + arguments.args + arguments.kwonlyargs + \
                        [a for a in (arguments.vararg, arguments.kwarg) if a]:
                    write(arg.arg, None)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        write(target.id, 'value', node.value)
                    else:
                        for leaf in ast.walk(target):
                            if isinstance(leaf, ast.Name):
                                write(leaf.id, None)
            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)):
                target = node.target
                if isinstance(target, ast.Name) and node.value is not None and \
                        (isinstance(node, ast.AnnAssign) or isinstance(node.op, ast.Add)):
                    write(target.id, 'value', node.value)
                else:
                    for leaf in ast.walk(target):
                        if isinstance(leaf, ast.Name):
                            write(leaf.id, None)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension, ast.withitem, ast.NamedExpr)):
                target = getattr(node, 'target', None) or getattr(node, 'optional_vars', None)
                for leaf in ast.walk(target) if target is not None else ():
                    if isinstance(leaf, ast.Name):
                        write(leaf.id, None)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                write(node.name, None)
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    write(name, None)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    write((alias.asname or alias.name).split('.')[0], None)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name):
                name, method, args = node.func.value.id, node.func.attr, node.args
                if method == 'append' and len(args) == 1:
                    write(name, 'item', args[0])
                elif method == 'insert' and len(args) == 2:
                    write(name, 'item', args[1])
                elif method == 'extend' and len(args) == 1:
                    write(name, 'items', args[0])
                elif method in ('append', 'insert', 'extend', '__setitem__', '__iadd__', 'update', 'setdefault'):
                    write(name, None)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and not _read_only(node, parents):
                # Handed on: whatever gets it may add to it.
                write(node.id, 'handed')
        named, changed = {}, True
        while changed:
            changed = False
            for name, done in writes.items():
                if name in named or any(kind is None for kind, _ in done):
                    continue
                values = [value for kind, value in done if kind == 'value']
                if all(kind in ('value', 'handed') for kind, _ in done) and values and \
                        all(self.spanned(value, assigned, named) for value in values):
                    named[name], changed = 'text', True
                elif not any(kind == 'handed' for kind, _ in done) and values and \
                        all(isinstance(value, (ast.ListComp, ast.GeneratorExp, ast.List)) and
                            self.items_spanned(value, assigned, named) for value in values) and \
                        all(self.spanned(value, assigned, named) for kind, value in done if kind == 'item') and \
                        all(self.items_spanned(value, assigned, named) for kind, value in done if kind == 'items'):
                    named[name], changed = 'list', True
        return named

    def of(self, expr, assigned):
        """The characters taken out of `expr` on its way into the string."""
        if isinstance(expr, ast.Name) and expr.id in assigned:
            return assigned[expr.id]
        if isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Slice):
            return self.of(expr.value, assigned)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            # text[:n] + '[...]': what was taken out of every value that is not a literal.
            operands = [o for o in (expr.left, expr.right) if not _not_text(o)]
            return set.intersection(*(self.of(o, assigned) for o in operands)) if operands else set()
        if not isinstance(expr, ast.Call):
            return set()
        name = _name(expr.func)
        if name in ('replace', 'sub', 'translate'):
            args = expr.args
            compiled = isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Name) \
                and expr.func.value.id in self.patterns
            if name == 'sub' and compiled:
                pattern, inner = self.patterns[expr.func.value.id], (args[1] if len(args) > 1 else None)
            else:
                pattern = args[0].value if args and isinstance(args[0], ast.Constant) else None
                inner = expr.func.value if name in ('replace', 'translate') else (args[2] if len(args) > 2 else None)
            out = self.of(inner, assigned) if inner is not None else set()
            if isinstance(pattern, str):
                out |= _taken_out(pattern)
            return out
        if name == 'join' and expr.args and isinstance(expr.func, ast.Attribute):
            arg = expr.args[0]
            joined = self.of(arg, assigned)
            # ' '.join(text.split()): the whitespace, newlines included, is gone.
            if isinstance(arg, ast.Call) and _name(arg.func) == 'split' and not arg.args:
                joined = joined | {NEWLINE} | self.of(arg.func.value, assigned)
            # ''.join(c for c in text if ...): what was taken out of text.
            if isinstance(arg, ast.GeneratorExp) and len(arg.generators) == 1 and \
                    isinstance(arg.elt, ast.Name) and isinstance(arg.generators[0].target, ast.Name) and \
                    arg.elt.id == arg.generators[0].target.id:
                joined = joined | self.of(arg.generators[0].iter, assigned)
            # ''.join(c for c in text if c.isprintable()): so are newlines.
            if isinstance(arg, ast.GeneratorExp) and any(
                    isinstance(test, ast.Call) and _name(test.func) == 'isprintable'
                    for comp in arg.generators for test in comp.ifs):
                joined = joined | {NEWLINE}
            return joined
        if name in ('strip', 'lstrip', 'rstrip', 'lower', 'upper', 'title', 'str') and expr.args[:1]:
            return self.of(expr.args[0], assigned)
        if name in ('strip', 'lstrip', 'rstrip', 'lower', 'upper', 'title') and isinstance(expr.func, ast.Attribute):
            return self.of(expr.func.value, assigned)
        if name in self.caps:
            return set(self.caps[name])
        return set()


# The user's own words: the command's parameters, and names made only from them.
USER_NAMES = {'params', 'command', 'channel', 'username', 'user', 'query', 'querytype', 'subcommand', 'sub'}
# A helper's parameter by one of these names is the indicator the user asked about.
QUERY_PARAMS = {'ip', 'domain', 'target', 'indicator', 'query_hash', 'hash', 'url', 'email', 'cve', 'ioc',
                'address', 'addr', 'host', 'hostname', 'sha256', 'md5', 'sha1', 'asn', 'term', 'keyword', 'mode'}


def _values(expr):
    """The names an expression reads as values: not the functions it calls."""
    called = {id(n.func) for n in ast.walk(expr) if isinstance(n, ast.Call)}
    return {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and id(n) not in called}


def _echoes(scope):
    """The names in a function that hold only what the user typed."""
    names = set(USER_NAMES)
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
        names |= {arg.arg for arg in scope.args.args if arg.arg in QUERY_PARAMS}
    changed = True
    while changed:
        changed = False
        for node in ast.walk(scope):
            if isinstance(node, (ast.Assign, ast.For)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                source = node.value if isinstance(node, ast.Assign) else node.iter
                used = _values(source)
                if used and used <= names and used & names:
                    for target in targets:
                        for leaf in ast.walk(target):
                            if isinstance(leaf, ast.Name) and leaf.id not in names:
                                names.add(leaf.id)
                                changed = True
    return names


def _an_echo(expr, echoes):
    used = _values(expr)
    return bool(used) and used <= echoes


def _not_text(expr):
    """A value that cannot carry Markdown: a number, a constant, a name in capitals."""
    if isinstance(expr, ast.Constant):
        return True
    if isinstance(expr, ast.Name):
        return expr.id.isupper()
    if isinstance(expr, ast.Call) and _name(expr.func) in NOT_TEXT:
        return True
    if isinstance(expr, ast.Attribute) and expr.attr == '__name__':
        return True
    if isinstance(expr, ast.BinOp) and not isinstance(expr.op, ast.Add):
        return True
    if isinstance(expr, ast.IfExp):
        return _not_text(expr.body) and _not_text(expr.orelse)
    # ', '.join(SUBCOMMANDS), sorted(CONSTANT): the module's own words.
    if isinstance(expr, ast.Call) and _name(expr.func) in ('join', 'sorted', 'list') and expr.args:
        return _not_text(expr.args[0])
    return False


# Calls that read a list without keeping or changing it.
READS = {'join', 'len', 'sorted', 'list', 'tuple', 'enumerate', 'reversed', 'any', 'all', 'bool', 'str', 'set',
         'zip', 'isinstance', 'min', 'max', 'sum', 'map', 'filter', 'repr', 'int', 'float', 'iter', 'next'}


def _read_only(node, parents):
    """Whether a name is only read where it is used: no alias, no call that may change it."""
    parent = parents.get(id(node))
    if isinstance(parent, ast.Attribute):
        return True  # a method of it: the ones that add to it are counted as writes
    if isinstance(parent, ast.Subscript):
        return node is parent.value  # `rows[0] = x` is counted as an assignment
    if isinstance(parent, ast.Call):
        return node is not parent.func and _name(parent.func) in READS and \
            not any(keyword.value is node for keyword in parent.keywords)
    if isinstance(parent, ast.keyword):
        return False
    if isinstance(parent, (ast.For, ast.AsyncFor, ast.comprehension)):
        return node is parent.iter
    # `rows or []` and `rows if ... else []` are `rows` itself: judged by where they go.
    if isinstance(parent, ast.IfExp) and node is not parent.test or isinstance(parent, ast.BoolOp):
        return _read_only(parent, parents)
    return isinstance(parent, (ast.Compare, ast.UnaryOp, ast.If, ast.While, ast.IfExp,
                               ast.FormattedValue, ast.BinOp, ast.Return, ast.Expr, ast.Assert))


def _context(before):
    """Where a value lands, from the text before it in the same string."""
    fences = before.count(FENCE)
    if fences % 2:
        return 'fence'
    ticks = before.replace(FENCE, '').count(BACKTICK)
    line = before.rsplit('\n', 1)[-1]
    in_cell = line.lstrip().startswith(PIPE)
    if ticks % 2:
        return 'code-cell' if in_cell else 'code'
    if in_cell:
        return 'cell'
    stripped = line.lstrip()
    if stripped.startswith(QUOTE):
        return 'quote'
    if stripped.startswith(HASH):
        return 'heading'
    if line.rfind('](') > line.rfind(')'):
        return 'link-url'
    if line.rfind('[') > line.rfind(']'):
        return 'link-text'
    return 'plain'


def _parts(node):
    """A string expression as a list of literal text and values, or None."""
    if isinstance(node, ast.JoinedStr):
        parts = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(str(value.value))
            elif isinstance(value, ast.FormattedValue):
                spec = ''.join(v.value for v in getattr(value.format_spec, 'values', [])
                               if isinstance(v, ast.Constant))
                parts.append((value.value, spec))
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _parts(node.left), _parts(node.right)
        if left is None and right is None:
            return None
        left = left if left is not None else [(node.left, '')]
        right = right if right is not None else [(node.right, '')]
        return left + right
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and \
            isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        pieces = re.split(r'%(?:\([^)]*\))?[-+ #0]*\d*(?:\.\d+)?([sdrifx%])', node.left.value)
        parts, index = [pieces[0]], 0
        for i in range(1, len(pieces), 2):
            kind = pieces[i]
            if kind == '%':
                parts.append('%')
            elif index < len(values):
                parts.append((values[index], '' if kind in 'sr' else 'd'))
                index += 1
            parts.append(pieces[i + 1])
        return parts
    if isinstance(node, ast.Call) and _name(node.func) == 'format' and \
            isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Constant) and \
            isinstance(node.func.value.value, str):
        named = {kw.arg: kw.value for kw in node.keywords if kw.arg}
        parts, index = [], 0
        try:
            fields = list(string.Formatter().parse(node.func.value.value))
        except ValueError:
            return None
        for text, field, spec, _conv in fields:
            parts.append(text)
            if field is None:
                continue
            if field == '' or field.isdigit():
                position = index if field == '' else int(field)
                index += 1
                value = node.args[position] if position < len(node.args) else None
            else:
                value = named.get(field.split('.')[0].split('[')[0])
            if value is not None:
                parts.append((value, spec or ''))
        return parts
    return None


def _outermost(tree):
    """The string-building expressions of a tree, without the ones nested in another."""
    found, inner = [], set()
    for node in ast.walk(tree):
        if id(node) in inner:
            continue
        parts = _parts(node) if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call)) else None
        if parts and any(isinstance(p, tuple) for p in parts):
            found.append((node, parts))
            for child in ast.walk(node):
                if child is not node and isinstance(child, (ast.BinOp, ast.JoinedStr)):
                    inner.add(id(child))
    return found


def _never_posted(node, parents):
    """A string that is logged, raised, sent in a request or used as a pattern or key."""
    parent = parents.get(id(node))
    while isinstance(parent, (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.IfExp, ast.keyword)) or \
            (isinstance(parent, ast.Dict) and any(value is node for value in parent.values)):
        node, parent = parent, parents.get(id(parent))
    if isinstance(parent, ast.Call) and _name(parent.func) in NOT_POSTED and node is not parent.func:
        return True
    if isinstance(parent, (ast.Raise, ast.Assert)):
        return True
    if isinstance(parent, ast.Call) and isinstance(parents.get(id(parent)), ast.Raise):
        return True
    if isinstance(parent, ast.Subscript) and node is parent.slice:
        return True
    if isinstance(parent, ast.Dict) and any(key is node for key in parent.keys):
        return True
    if isinstance(parent, ast.Compare):
        return True
    # Assigned to a request's address, parameters or headers.
    if isinstance(parent, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
        targets = parent.targets if isinstance(parent, ast.Assign) else [parent.target]
        for target in targets:
            base = target.value if isinstance(target, ast.Subscript) else target
            label = getattr(base, 'id', None) or getattr(base, 'attr', None) or ''
            if REQUEST_NAMES.search(label):
                return True
    return False


REQUEST_NAMES = re.compile(r'url|uri|endpoint|path|query(string)?$|params|headers|payload|body|data$|cookies|auth',
                           re.IGNORECASE)


def _a_url(parts):
    first = parts[0] if parts and isinstance(parts[0], str) else ''
    if first.lstrip().startswith(('http://', 'https://', '/')) and not first.lstrip().startswith('//'):
        return True
    # settings.APIURL[...] + 'path', or a value named like an address first.
    lead = parts[0][0] if parts and isinstance(parts[0], tuple) else None
    return lead is not None and bool(re.search(r'url|uri|endpoint|base', ast.unparse(lead), re.IGNORECASE))


def audit_source(source, name='module'):
    """Every site of one module's source: a list of dicts."""
    tree = ast.parse(source)
    escapers = Escapers(tree)
    parents = {id(child): node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    sites = []
    scopes = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    seen = set()
    for scope in scopes + [tree]:
        # A variable that was escaped when it was assigned keeps what was taken out.
        assigned = _assignments(scope, escapers.of)
        named = escapers.named(scope, assigned)
        echoes = _echoes(scope)
        for node, parts in _outermost(scope):
            if id(node) in seen:
                continue
            seen.add(id(node))
            if _never_posted(node, parents) or _a_url(parts):
                continue
            before = ''
            for part in parts:
                if isinstance(part, str):
                    before += part
                    continue
                expr, spec = part
                context = _context(before)
                before += '\x00'
                if _not_text(expr) or NUMERIC_SPEC.search(spec or ''):
                    continue
                # A value that is itself a string built here is judged inside.
                if _parts(expr) and any(isinstance(p, tuple) for p in _parts(expr) or []):
                    continue
                if isinstance(expr, ast.Call) and _name(expr.func) == 'join' and \
                        isinstance(expr.args[0] if expr.args else None, (ast.GeneratorExp, ast.ListComp)) and \
                        _outermost(expr.args[0]):
                    continue
                taken = escapers.of(expr, assigned)
                if context in INSIDE:
                    missing = NEEDS[context] - taken
                    if not missing:
                        continue
                    kind = 'breakout'
                elif context != 'link-url' and escapers.spanned(expr, assigned, named):
                    continue
                else:
                    missing = set()
                    kind = 'exposed'
                if _an_echo(expr, echoes):
                    kind = 'echo-' + kind
                sites.append({
                    'module': name,
                    'line': getattr(expr, 'lineno', node.lineno),
                    'context': context,
                    'kind': kind,
                    'value': ast.unparse(expr)[:80],
                    'missing': sorted(missing, key=[BACKTICK, PIPE, NEWLINE, FENCE].index),
                })
    sites.sort(key=lambda site: site['line'])
    return sites


def audit(root=ROOT):
    sites = []
    for path in sorted((root / 'commands').glob('*/command.py')):
        sites += audit_source(path.read_text(), path.parent.name)
    return sites


KINDS = ('breakout', 'exposed', 'echo-breakout', 'echo-exposed')


def _show(char):
    return {NEWLINE: 'newline', BACKTICK: 'backtick', PIPE: 'pipe', FENCE: '```'}.get(char, char)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--module', help='list every site of this module')
    parser.add_argument('--json', action='store_true', help='every site, as JSON')
    parser.add_argument('--root', type=Path, default=ROOT, help='the checkout to read')
    args = parser.parse_args(argv)
    sites = audit(args.root)
    if args.module:
        sites = [site for site in sites if site['module'] == args.module]
    if args.json:
        json.dump(sites, sys.stdout, indent=1)
        print()
        return 0
    if args.module:
        for site in sites:
            missing = f" (not taken out: {', '.join(_show(c) for c in site['missing'])})" if site['missing'] else ''
            print(f"{site['line']:5}  {site['kind']:8}  {site['context']:9}  {site['value']}{missing}")
        return 0
    modules = {}
    for site in sites:
        counts = modules.setdefault(site['module'], dict.fromkeys(KINDS, 0))
        counts[site['kind']] += 1
    print(f"{'module':16} " + '  '.join(f'{kind:>15}' for kind in KINDS))
    for module, counts in sorted(modules.items(), key=lambda kv: tuple(-kv[1][k] for k in KINDS) + (kv[0],)):
        print(f"{module:16} " + '  '.join(f'{counts[kind]:15}' for kind in KINDS))
    totals = {kind: sum(c[kind] for c in modules.values()) for kind in KINDS}
    print(f"{len(modules)} modules: " + ', '.join(f'{totals[kind]} {kind}' for kind in KINDS))
    return 0


if __name__ == '__main__':
    sys.exit(main())
