import json
import unittest
from unittest.mock import patch

from tools import lab


class MetadataTests(unittest.TestCase):
    def test_metadata_uses_running_container_images_without_tag_aliases(self):
        def command(*args, **kwargs):
            if args[0] == "git":
                return "abc123" if "rev-parse" in args else ""
            self.assertEqual(args[:2], ("docker", "inspect"))
            self.assertEqual(args[3:], ("--format", "{{.Image}}"))
            return "sha256:" + args[2]

        def compose(*args, **kwargs):
            if args[:2] == ("ps", "-q"):
                return args[2] + "-container"
            values = json.loads(kwargs["input"])
            self.assertEqual(values["runtime_image"], "sha256:service-a-container")
            self.assertEqual(values["bao_image"], "sha256:bao-container")
            self.assertEqual(values["db_image"], "sha256:db-container")

        with patch.object(lab, "command", side_effect=command), patch.object(lab, "compose", side_effect=compose) as call:
            lab.metadata()
        self.assertEqual(call.call_count, 4)

    def test_metadata_refuses_missing_running_container(self):
        with patch.object(lab, "command", return_value=""), patch.object(lab, "compose", return_value=""):
            with self.assertRaises(ValueError):
                lab.metadata()


if __name__ == "__main__":
    unittest.main()
