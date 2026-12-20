"""The welcome banner in the container's configuration.

config.container.yaml names no real welcome channel and no environment variable
fills one in. With the banner on, the bot is never in that channel, its member
list stays None, and the next membership event fails in handle_event.
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class ContainerWelcomeBannerTests(unittest.TestCase):

    def test_the_banner_is_off_in_the_container(self):
        config = (ROOT / 'config.container.yaml').read_text()
        self.assertRegex(config, r'(?m)^  welcome: False\b')

    def test_the_banner_stays_as_it_was_outside_the_container(self):
        config = (ROOT / 'config.defaults.yaml').read_text()
        self.assertRegex(config, r'(?m)^  welcome: True\b')


if __name__ == '__main__':
    unittest.main()
