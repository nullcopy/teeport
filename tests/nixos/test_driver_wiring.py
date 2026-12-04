"""Pure driver-source checks; these do not execute a VM or any guest command."""

import ast
from contextlib import redirect_stdout
import io
from pathlib import Path
import textwrap
import unittest
from unittest.mock import Mock, call


ROOT = Path(__file__).resolve().parents[2]
GPU_SCRIPT = (ROOT / "nix/check-gpu-enrolled.nix").read_text().split("testScript = ''", 1)[1].rsplit("'';", 1)[0]
QUALIFICATION_UNIT = "teeport-nvidia-worker@qualification.service"
SERVICE_SOURCE = (ROOT / "tests/nixos/service.nix").read_text()
SERVICE_LIFECYCLE = SERVICE_SOURCE.split("+ pkgs.lib.optionalString (!configurationOnly) ''", 1)[1].rsplit("'';", 1)[0]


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

    def test_only_service_start_allows_reboot(self):
        start = next(line.strip() for line in SERVICE_SOURCE.splitlines() if "machine.start(" in line)
        conditional = '${if configurationOnly then "False" else "True"}'
        self.assertIn(conditional, start)
        for configuration_only in [False, True]:
            machine = Mock()
            with self.subTest(configuration_only=configuration_only):
                exec(start.replace(conditional, str(not configuration_only)), {"machine": machine})
                machine.start.assert_called_once_with(allow_reboot=not configuration_only)

    def test_sanitized_client_output_is_forwarded(self):
        script = ast.parse(textwrap.dedent(SERVICE_LIFECYCLE))
        prints = [
            node for node in script.body if isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name)
            and node.value.func.id == "print"
        ]
        self.assertEqual(len(prints), 1)
        client = prints[0].value.args[0]
        self.assertIsInstance(client, ast.Call)
        self.assertEqual(ast.unparse(client.func), "machine.succeed")
        self.assertEqual(client.args[0].value, "${pkgs.python3}/bin/python3 ${./service_client.py}")
        machine = Mock()
        machine.succeed.return_value = (
            "shutdown_response status_class=408 bytes=319 terminal=eof "
            "response_class=fixed_408 process=gone deadline=within"
        )
        output = io.StringIO()
        with redirect_stdout(output):
            exec(compile(ast.Module(body=prints, type_ignores=[]), "<client output>", "exec"),
                 {"machine": machine})
        self.assertEqual(output.getvalue(), machine.succeed.return_value + "\n")

    def test_reboot_reconnect_and_floor_persistence_are_enforced(self):
        script = ast.parse(textwrap.dedent(SERVICE_LIFECYCLE))
        index = next(i for i, node in enumerate(script.body) if isinstance(node, ast.Assign)
                     and ast.unparse(node.targets[0]) == "floor_before_reboot")
        code = compile(ast.Module(body=script.body[index:], type_ignores=[]), "<floor reboot>", "exec")
        for changed in [False, True]:
            machine = Mock()
            machine.succeed.side_effect = ["public_floor", "changed_floor" if changed else "public_floor"]
            with self.subTest(changed=changed):
                if changed:
                    with self.assertRaises(AssertionError):
                        exec(code, {"machine": machine})
                else:
                    exec(code, {"machine": machine})
                    self.assertEqual(machine.mock_calls, [
                        call.succeed("cat /var/lib/teeport-policy/floor.json"),
                        call.reboot(),
                        call.wait_for_unit("multi-user.target"),
                        call.succeed("cat /var/lib/teeport-policy/floor.json"),
                        call.fail("systemctl start teeport.service"),
                        call.fail("ss -lntH '( sport = :8787 )' | grep ."),
                    ])


if __name__ == "__main__":
    unittest.main()
