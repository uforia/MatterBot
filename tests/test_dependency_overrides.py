"""The stanza that argostranslate pins is replaced after the requirements are installed (#303).

argostranslate 1.11.0 requires stanza==1.10.1, which is affected by
CVE-2026-54499 (fixed in 1.12.2). requirements.txt cannot ask for a newer one:
pip refuses the two together. So the newer version is installed in a second
step, from requirements-override.txt. These checks keep that step from being
dropped from the container image or the instructions.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXED_IN = (1, 12, 2)


def _requirements(name):
    lines = (ROOT / name).read_text().splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith('#')]


class StanzaOverrideTests(unittest.TestCase):
    def test_the_override_asks_for_a_fixed_stanza(self):
        stanza = [line for line in _requirements('requirements-override.txt') if line.lower().startswith('stanza')]
        self.assertEqual(len(stanza), 1)
        match = re.fullmatch(r'stanza>=(\d+)\.(\d+)\.(\d+)', stanza[0])
        self.assertIsNotNone(match, stanza[0])
        self.assertGreaterEqual(tuple(int(part) for part in match.groups()), FIXED_IN)

    def test_requirements_txt_does_not_name_stanza_itself(self):
        # Next to an unpinned argostranslate, pip would either refuse the pair or
        # pick an older argostranslate to satisfy it.
        names = [re.split(r'[<>=!~\[ ]', line, maxsplit=1)[0].lower() for line in _requirements('requirements.txt')]
        self.assertIn('argostranslate', names)
        self.assertNotIn('stanza', names)

    def test_the_image_installs_the_override_after_the_requirements(self):
        dockerfile = (ROOT / 'Dockerfile').read_text()
        first = dockerfile.index('RUN pip install --no-cache-dir -r requirements.txt\n')
        second = dockerfile.index('RUN pip install --no-cache-dir -r requirements-override.txt\n')
        self.assertLess(first, second, 'in one install, or before it, pip keeps the pinned version')
        copied = dockerfile.index('COPY requirements.txt requirements-override.txt ./')
        self.assertLess(copied, first)

    def test_the_readme_gives_both_commands(self):
        readme = (ROOT / 'README.md').read_text()
        self.assertIn('pip install -r requirements.txt\n  pip install -r requirements-override.txt\n', readme)


if __name__ == '__main__':
    unittest.main()
