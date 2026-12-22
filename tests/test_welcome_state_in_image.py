"""The welcome module's state in the container image.

The image runs as `app` and /app belongs to root, so commands/welcome/state.db,
where the module keeps its state (defaults.DB_PATH), has to be a link into the
/data volume. Read from the files: there is no image to start in a test.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class WelcomeStateInTheImageTests(unittest.TestCase):
    """The image runs as `app` and /app is root's: the welcome module's
    state.db has to be a link into the /data volume."""

    def test_the_welcome_state_is_linked_into_the_volume(self):
        dockerfile = (ROOT / 'Dockerfile').read_text()
        self.assertIn('ln -s /data/welcome-state.db /app/commands/welcome/state.db', dockerfile)
        self.assertLess(dockerfile.index('welcome-state.db'), dockerfile.index('USER app'))

    def test_a_local_welcome_state_stays_out_of_the_image(self):
        lines = (ROOT / '.dockerignore').read_text().splitlines()
        self.assertIn('commands/welcome/state.db*', lines)

    def test_the_link_is_where_the_module_looks(self):
        defaults = (ROOT / 'commands' / 'welcome' / 'defaults.py').read_text()
        self.assertTrue(re.search(r"DB_PATH = _os\.path\.join\(_os\.path\.dirname\(.*__file__\)\), 'state\.db'\)",
                                  defaults))


if __name__ == '__main__':
    unittest.main()
