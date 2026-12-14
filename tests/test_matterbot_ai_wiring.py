"""Wiring tests for the AI analyst's integration with matterbot.py.

matterbot.py imports mattermostdriver and relies on a module-level `options`
global that only exists under __main__, so it cannot be imported under the
dependency-free CI runner. Structural claims are therefore asserted against its
AST (as tests/test_module_contracts.py does for the command modules).

AST tests alone are too weak for this feature -- they can pass while the real bot
breaks -- so the callback CONTRACTS (thread shape, post shape) are additionally
tested for real in tests/test_ai_analyst.py against pure functions that
ai_analyst.py owns. Keep it that way: any logic worth testing belongs in
ai_analyst.py, not in matterbot.py.
"""

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATTERBOT = ROOT / "matterbot.py"
# The loader and the runner moved out of matterbot.py so they can be imported
# and tested for real: see tests/test_matterbot_core.py.
CORE = ROOT / "matterbot_core.py"


def _tree():
    return ast.parse(MATTERBOT.read_text())


def _method(name):
    for node in ast.walk(_tree()):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    return None


def _argnames(node):
    args = node.args
    return [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]


class SendMessageTests(unittest.TestCase):
    def test_send_message_accepts_props(self):
        node = _method("send_message")
        self.assertIsNotNone(node, "send_message not found in matterbot.py")
        self.assertIn(
            "props", _argnames(node),
            "send_message must accept props so AI posts can be tagged as narrative "
            "or evidence and reconstructed correctly",
        )

    def test_send_message_puts_a_card_on_the_last_block_only(self):
        node = _method("send_message")
        self.assertIn("attachments", [a.arg for a in node.args.args])
        source = MATTERBOT.read_text()
        self.assertIn('if idx == len(blocks) - 1 and attachments:', source)
        self.assertIn('opts.setdefault("props", {})["attachments"] = attachments', source)

    def test_the_channel_shows_a_card_unless_cards_are_switched_off(self):
        source = MATTERBOT.read_text()
        self.assertIn("card = message.get('card') if options.Matterbot.get('cards', True) else None", source)

    def test_send_message_stamps_a_part_index_on_split_posts(self):
        # send_message splits long text across several posts. Without a part index,
        # a long AI narrative is replayed to the model as N separate assistant
        # turns AND its tool budget is counted N times.
        source = MATTERBOT.read_text()
        self.assertIn(
            "ai_part", source,
            "send_message must stamp a part index onto the props of each block of "
            "a split message",
        )


class RunModuleTests(unittest.TestCase):
    def test_run_module_exists_and_is_async(self):
        node = _method("run_module")
        self.assertIsNotNone(node, "run_module not found in matterbot.py")
        self.assertIsInstance(node, ast.AsyncFunctionDef, "run_module must be a coroutine")

    def test_run_module_returns_the_module_result(self):
        node = _method("run_module")
        returns = [n for n in ast.walk(node) if isinstance(n, ast.Return) and n.value is not None]
        self.assertTrue(
            returns,
            "run_module must RETURN the module result dict -- the AI executor feeds "
            "it back to the model rather than posting it",
        )

    def test_call_module_delegates_to_run_module(self):
        node = _method("call_module")
        self.assertIsNotNone(node)
        called = {
            n.func.attr for n in ast.walk(node)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
        }
        self.assertIn(
            "run_module", called,
            "call_module must delegate execution to run_module so the posting path "
            "and the AI path share one executor",
        )


class QuotaWiringTests(unittest.TestCase):
    """The limits and the cache are tested for real in tests/test_matterbot_quota.py.
    matterbot.py only has to hand them the right things."""

    def test_run_module_names_the_module_so_the_call_is_counted(self):
        source = ast.get_source_segment(MATTERBOT.read_text(), _method("run_module"))
        self.assertIn("module=module", source)

    def test_the_runner_gets_a_quota_and_the_final_registry(self):
        source = ast.get_source_segment(MATTERBOT.read_text(), _method("__init__"))
        self.assertIn("quota=matterbot_core.quota_from_config(options.Modules)", source)
        # load_bindmap() replaces self.commands, so the hand-over must come after it.
        self.assertGreater(source.index("self._runner.commands = self.commands"),
                           source.index("self.load_bindmap()"))
        self.assertGreater(source.index("self._runner.commands = self.commands"),
                           source.index("matterbot_core.resolve_commands("))

    def test_a_refused_call_is_reported_as_such_and_not_as_an_error(self):
        source = ast.get_source_segment(MATTERBOT.read_text(), _method("call_module"))
        refused = source.index("except matterbot_core.QuotaExceeded")
        self.assertLess(refused, source.index("except Exception"))
        self.assertIn("str(refused)", source)

    def test_both_config_files_carry_the_settings(self):
        for name in ("config.defaults.yaml", "config.container.yaml"):
            block = (ROOT / name).read_text().split("\nModules:", 1)[1].split("\nAI:", 1)[0]
            self.assertIn('statefile: "matterbot-state.db"', block, name)
            self.assertIn("cache_seconds: 900", block, name)

    def test_the_container_keeps_the_state_file_on_the_data_volume(self):
        self.assertIn("ln -s /data/matterbot-state.db /app/matterbot-state.db",
                      (ROOT / "Dockerfile").read_text())


class AIWiringTests(unittest.TestCase):
    def test_aitool_is_read_off_the_handler(self):
        source = CORE.read_text()
        self.assertIn("'aitool'", source,
                      "the command registry must carry an 'aitool' key")
        self.assertIn("'aitool', False", source,
                      "the AI opt-in must be read off process() (@cmdutils.aitool) "
                      "and default to False, so an undecorated module is never "
                      "offered to the model")
        self.assertNotIn("settings.AITOOL", MATTERBOT.read_text())
        self.assertNotIn(
            "settings.AITOOL", source,
            "the AI opt-in must NOT be readable from defaults.py/settings.py: a "
            "config file could then widen exposure past what a developer marked "
            "safe, which is the inverse of how the gate is documented",
        )

    def test_ai_is_only_constructed_when_enabled(self):
        source = MATTERBOT.read_text()
        self.assertIn("AIAnalyst", source)
        self.assertIn("getattr(options, 'AI', None)", source,
                      "a config.yaml with no AI: block must not raise")

    def test_thread_normalisation_is_delegated_to_ai_analyst(self):
        # Keep logic OUT of matterbot.py: it cannot be imported under the dep-free
        # runner, so anything living there is effectively untested.
        self.assertIn("normalise_thread", MATTERBOT.read_text())

    def test_help_covers_the_analyst(self):
        # The analyst is no module, so the module loop in help_message() never
        # finds it: without these two lines it is absent from the list of
        # commands, and asking for its help posts nothing at all.
        source = ast.unparse(_method("help_message"))
        self.assertIn("self.ai.bind in params", source,
                      "help for the AI bind must be answered")
        self.assertIn("self.ai.help_text()", source,
                      "the help text must come from ai_analyst.py, where it is tested")
        self.assertIn("commands.add('`' + self.ai.bind + '`')", source,
                      "the AI bind must be listed among the commands")

    def test_dispatch_routes_the_ai_bind(self):
        node = _method("handle_post")
        self.assertIsNotNone(node)
        called = {n.func.attr for n in ast.walk(node)
                  if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        self.assertIn("handle", called,
                      "handle_post must dispatch the @ai bind to AIAnalyst.handle()")


class ConfigDefaultsTests(unittest.TestCase):
    def test_ai_block_is_present_and_disabled_by_default(self):
        config = (ROOT / "config.defaults.yaml").read_text()
        self.assertIn("\nAI:", config)
        self.assertRegex(config, r"enabled:\s*False")
        for key in ("base_url", "model", "api_key", "bind", "evidence",
                    "max_tool_calls_per_turn", "max_tool_calls_per_thread",
                    "max_iterations", "timeout", "max_history_turns",
                    "max_evidence_chars", "modules", "blocked_modules",
                    "temperature", "system_prompt"):
            self.assertIn(f"{key}:", config, f"AI config key {key} is missing")


class PackagingTests(unittest.TestCase):
    def test_ai_analyst_is_shipped_as_a_py_module(self):
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn(
            '"ai_analyst"', pyproject,
            "py-modules lists only matterbot and matterfeed, so a top-level "
            "ai_analyst.py would be silently dropped on install",
        )

    def test_matterbot_core_is_shipped_as_a_py_module(self):
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn(
            '"matterbot_core"', pyproject,
            "matterbot.py and ai_analyst.py both import matterbot_core, so an "
            "install without it cannot start",
        )

    def test_python_floor_matches_reality(self):
        # main already calls asyncio.timeout (3.11+), so >=3.9 is a lie today.
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn("requires-python = \">=3.11\"", pyproject)


if __name__ == "__main__":
    unittest.main()


class AiRegistryTests(unittest.TestCase):
    def test_the_registry_shape_is_delegated_to_the_core(self):
        # The behaviour itself (AI types override dispatch types) is tested for
        # real in tests/test_matterbot_core.py.
        source = ast.get_source_segment(MATTERBOT.read_text(), _method("_ai_registry"))
        self.assertIn("matterbot_core.tool_registry(self.commands)", source)

    def test_the_ai_tool_runner_is_delegated_to_the_core(self):
        source = ast.get_source_segment(MATTERBOT.read_text(), _method("_ai_run_tool"))
        # run_outcome(): run_text()'s promises (never raises, never leaks), with
        # the status the lookup record needs (#435).
        self.assertIn("self._runner.run_outcome(", source)
