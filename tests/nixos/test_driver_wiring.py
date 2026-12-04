"""Pure driver-source checks; these do not execute a VM or any guest command."""

import ast
from pathlib import Path
import textwrap
import unittest
from unittest.mock import Mock


ROOT = Path(__file__).resolve().parents[2]
GPU_SCRIPT = (ROOT / "nix/check-gpu-enrolled.nix").read_text().split("testScript = ''", 1)[1].rsplit("'';", 1)[0]
QUALIFICATION_UNIT = "teeport-nvidia-worker@qualification.service"


class DriverWiringTests(unittest.TestCase):
    def gpu_property_assertions(self):
        script = ast.parse(textwrap.dedent(GPU_SCRIPT))
        assertions = [
            node for node in script.body if isinstance(node, ast.Assert)
            and any(isinstance(part, ast.Constant) and isinstance(part.value, str)
                    and QUALIFICATION_UNIT in part.value for part in ast.walk(node))
        ]
        self.assertEqual(len(assertions), 3)
        return compile(ast.Module(body=assertions, type_ignores=[]), "<GPU property assertions>", "exec")

    def test_qualification_instance_is_only_queried_never_started(self):
        script = ast.parse(textwrap.dedent(GPU_SCRIPT))
        commands = [
            node.value for node in ast.walk(script)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and QUALIFICATION_UNIT in node.value
        ]
        self.assertCountEqual(commands, [
            f"systemctl show {QUALIFICATION_UNIT} -p {prop} --value"
            for prop in ["LoadState", "RuntimeMaxUSec", "ActiveState"]
        ])
        self.assertNotIn("systemctl show teeport-nvidia-worker@.service", GPU_SCRIPT)

    def test_loaded_ten_second_inactive_assertions_remain_enforced(self):
        code = self.gpu_property_assertions()
        expected = {"LoadState": "loaded", "RuntimeMaxUSec": "10s", "ActiveState": "inactive"}
        for changed in [None, *expected]:
            properties = dict(expected)
            if changed:
                properties[changed] = "unexpected"
            machine = Mock()
            machine.succeed.side_effect = lambda command: properties[command.split("-p ")[1].split()[0]] + "\n"
            with self.subTest(changed=changed):
                if changed:
                    with self.assertRaises(AssertionError):
                        exec(code, {"machine": machine})
                else:
                    exec(code, {"machine": machine})


if __name__ == "__main__":
    unittest.main()
