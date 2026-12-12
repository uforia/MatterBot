#!/usr/bin/env python3
"""Operator-supplied relevance scorer for feed posts (issue #298).

A channel that subscribes to a feed module gets everything the module emits.
The operator can point matterfeed at a Python file of their own that defines

    def score(module_name, channel, content):
        return 0.2, 'a short reason'

and set a threshold. A post that scores below the threshold is not posted.
MatterBot ships no scorer: what is relevant is the operator's to say.

Two rules are fixed here, not left to the scorer:

  The scorer can only withhold. It is handed the module name, the channel and
  the text, and its answer is a number and a reason. Nothing it returns can add
  a post, add a channel or change a post's text.

  Anything but a well-formed score posts. A scorer that raises, does not answer
  in time, or returns something that is not `(number, reason)` leaves the post
  to be posted as if there were no scorer, and the caller logs why. A filter
  that fails must not look like a quiet week.

Stdlib-only, like feedhistory, so it is testable under the dependency-free CI
runner.
"""

import importlib.util
import math
import os
import threading
import uuid
from collections import namedtuple

DEFAULT_TIMEOUT = 5.0
_MAX_REASON = 200

# post:    whether the post goes to the channel
# score:   the scorer's number, or None when it gave none
# reason:  the scorer's reason, on one line
# failure: why the scorer's answer could not be used, or None
Verdict = namedtuple('Verdict', 'post score reason failure')

# The scorer's function per (path, mtime): the operator's file is executed once
# per version, not once per feed cycle. It may load a model.
_loaded = {}


class ScorerConfigError(Exception):
    """The `Modules.scorer` block is there but cannot be used."""


class _TimedOut(Exception):
    pass


def _one_line(text):
    """str(text), printable and short: it goes into a log line and may quote feed text."""
    line = ''.join(c if c.isprintable() else ' ' for c in str(text))
    return line if len(line) <= _MAX_REASON else line[:_MAX_REASON - 4] + ' ...'


def _call(func, args, timeout):
    """func(*args), or _TimedOut after `timeout` seconds.

    The call runs in a daemon thread, which cannot be stopped: one that never
    returns stays behind until its worker process ends, at the end of the cycle.
    """
    box = {}

    def run():
        try:
            box['value'] = func(*args)
        except BaseException as e:  # SystemExit from a scorer must not end the worker
            box['error'] = e

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise _TimedOut()
    if 'error' in box:
        raise box['error']
    return box['value']


class Scorer(object):
    def __init__(self, func, threshold, timeout=DEFAULT_TIMEOUT, source=None):
        self.func = func
        self.threshold = float(threshold)
        self.timeout = float(timeout)
        self.source = source
        # Set on the first timeout. A scorer that hangs is not asked again by this
        # process: every further call would cost the module `timeout` seconds of
        # its own run time, and the feed runner kills a module that takes too long.
        self.stuck = False

    def judge(self, module_name, channel, content):
        """The Verdict for one post. Only a well-formed score below the threshold withholds it."""
        if self.stuck:
            return Verdict(True, None, '', None)
        try:
            answer = _call(self.func, (module_name, channel, content), self.timeout)
        except _TimedOut:
            self.stuck = True
            return Verdict(True, None, '', f'the scorer did not answer within {self.timeout:g} seconds '
                                           'and is not asked again in this run')
        except BaseException as e:
            return Verdict(True, None, '', f'the scorer raised {type(e).__name__}: {_one_line(e)}')
        try:
            score, reason = answer
        except (TypeError, ValueError):
            return Verdict(True, None, '', f'the scorer returned {_one_line(repr(answer))} instead of (score, reason)')
        if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score):
            return Verdict(True, None, '', f'the score {_one_line(repr(score))} is not a number')
        return Verdict(score >= self.threshold, float(score), _one_line(reason), None)


def _number(config, name, default=None):
    value = config.get(name, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ScorerConfigError(f"'{name}' must be a number, not {value!r}")
    return float(value)


def load(config):
    """A Scorer from the `Modules.scorer` block of the config, or None when there is none.

        scorer:
          file: "scorer.py"   # defines score(module_name, channel, content) -> (number, reason)
          threshold: 0.5      # a post scoring below this is not posted
          timeout: 5          # optional: seconds one call may take

    Raises ScorerConfigError when the block is there but cannot be used.
    """
    if not config:
        return None
    if not isinstance(config, dict):
        raise ScorerConfigError(f'expected a mapping with file and threshold, not {config!r}')
    threshold = _number(config, 'threshold')
    timeout = _number(config, 'timeout', DEFAULT_TIMEOUT)
    if timeout <= 0:
        raise ScorerConfigError(f"'timeout' must be above 0, not {timeout:g}")
    if not isinstance(config.get('file'), str) or not config['file']:
        raise ScorerConfigError("'file' must be the path of a Python file")
    path = os.path.abspath(os.path.expanduser(config['file']))
    try:
        version = (path, os.stat(path).st_mtime_ns)
    except OSError as e:
        raise ScorerConfigError(f'cannot read {path}: {e.strerror or e}')
    if version not in _loaded:
        spec = importlib.util.spec_from_file_location(f'feed_scorer_{uuid.uuid4().hex}', path)
        if not spec or spec.loader is None:
            raise ScorerConfigError(f'{path} is not a Python file')
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except (Exception, SystemExit) as e:
            raise ScorerConfigError(f'{path} could not be loaded: {type(e).__name__}: {_one_line(e)}')
        func = getattr(module, 'score', None)
        if not callable(func):
            raise ScorerConfigError(f'{path} does not define a score() function')
        _loaded.clear()
        _loaded[version] = func
    return Scorer(_loaded[version], threshold, timeout, source=path)
