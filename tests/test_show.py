import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from glassbox.show import MSF_COMMANDS, run_msf_prelude


class ShowTests(unittest.TestCase):
    def test_msf_prelude_is_fixed_and_non_executing(self):
        forbidden_commands = ("run", "exploit", "rexploit", "check", "sessions -i", "use exploit/", "set payload")
        for command in MSF_COMMANDS:
            normalized = command.strip().lower()
            self.assertFalse(any(normalized == item or normalized.startswith(item + " ") for item in forbidden_commands))

    def test_generated_resource_contains_only_allowlisted_console_commands(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary)
            with patch("glassbox.show.shutil.which", return_value="/bin/true"):
                self.assertTrue(run_msf_prelude(destination, delay=0.1))
            resource = (destination / "generated-cinematic-prelude.rc").read_text(encoding="utf-8")
            for command in MSF_COMMANDS:
                self.assertIn(command + "\n", resource)
            self.assertTrue(resource.rstrip().endswith("exit -y"))


if __name__ == "__main__":
    unittest.main()
