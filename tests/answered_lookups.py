"""Shared by the asnwhois, geolookup and macvendors tests: run a module with its requests answered per URL."""

import importlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_command_output_safety as harness  # noqa: E402
from matterbot_structured import to_legacy  # noqa: E402


class Answer:
    """A response: JSON for a dict or list, plain text for a str, an error on .json() for an exception."""

    def __init__(self, status, payload):
        self.status_code, self._payload = status, payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    @property
    def text(self):
        return self._payload if isinstance(self._payload, str) else json.dumps(self._payload, default=str)

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        if isinstance(self._payload, str):
            return json.loads(self._payload)
        return json.loads(json.dumps(self._payload))


def run(module, params, routes, raises=None):
    """process() with each GET answered by the first route whose key is in its URL: (result, text, the requests).

    `raises` names an exception class of the module's `requests` (such as 'ConnectionError') that every request raises.
    """
    with harness._isolated(REPO_ROOT):
        command = importlib.import_module(f'commands.{module}.command')
        asked = []

        def get(url, **kwargs):
            asked.append((url, kwargs))
            if raises:
                raise getattr(command.requests.exceptions, raises)('down')
            return next((Answer(*reply) for part, reply in routes.items() if part in url), Answer(404, {}))

        command.requests.get = get
        result = command.process('@' + module, 'soc', 'alice', list(params), [], None)
        text = '\n'.join(message['text'] for message in to_legacy(result)['messages'])
        return result, text, asked
