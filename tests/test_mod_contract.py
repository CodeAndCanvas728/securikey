"""The optional Claude Code mod keeps its own copy of the secret-name rule; it must not drift."""
import re
import unittest
from pathlib import Path

from securikey.store import NAME_RE

LOGIC = Path(__file__).resolve().parent.parent / "plugin" / "hooks" / "modlogic.js"


class NameRuleTest(unittest.TestCase):
    def test_the_mod_name_pattern_is_the_stores(self):
        match = re.search(r"export const NAME_PATTERN = '([^']+)'", LOGIC.read_text())
        self.assertEqual(match and match.group(1), NAME_RE.pattern, "NAME_PATTERN literal not found or different")


if __name__ == "__main__":
    unittest.main()
