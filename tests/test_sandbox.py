"""Validation of the trusted host's local Sandbox configuration."""

import unittest

from maple.sandbox import BoundaryVolumes, checkbox_command, inkbox_command, inkbox_mounts, sandbox_command


class SandboxConfigurationTest(unittest.TestCase):
    def test_rejects_volume_option_injection_and_aliasing(self):
        with self.assertRaises(ValueError):
            sandbox_command("maple:local", "workspace,readonly", "home", "tmp", ["python3"])
        with self.assertRaises(ValueError):
            inkbox_mounts("same", "same", "tmp")

    def test_rejects_an_option_as_an_image_name(self):
        with self.assertRaises(ValueError):
            sandbox_command("--privileged", "workspace", "home", "tmp", ["python3"])

    def test_trusted_volumes_cannot_alias_sandbox_or_each_other(self):
        with self.assertRaises(ValueError):
            BoundaryVolumes("workspace", "home", "tmp", "workspace", "rules", "checkbox", "relay", "channel", "gateway", "worker")
        with self.assertRaises(ValueError):
            BoundaryVolumes("workspace", "home", "tmp", "inkbox", "rules", "rules", "relay", "channel", "gateway", "worker")
        with self.assertRaises(ValueError):
            BoundaryVolumes("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "relay", "gateway", "worker")
        with self.assertRaises(ValueError):
            BoundaryVolumes("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "channel", "relay", "worker")
        with self.assertRaises(ValueError):
            BoundaryVolumes("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "channel", "gateway", "inkbox")

    def test_trusted_process_commands_are_not_docker_options(self):
        volumes = BoundaryVolumes("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "channel", "gateway", "worker")
        with self.assertRaises(ValueError):
            inkbox_command("--privileged", volumes, ["python3"])
        with self.assertRaises(ValueError):
            checkbox_command("maple:local", volumes, "python3")

    def test_roles_have_distinct_uids_and_channel_group(self):
        volumes = BoundaryVolumes("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "channel", "gateway", "worker")
        sandbox = sandbox_command("maple:local", "workspace", "home", "tmp", ["python3"])
        inkbox = inkbox_command("maple:local", volumes, ["python3"])
        checkbox = checkbox_command("maple:local", volumes, ["python3"])
        self.assertEqual(sandbox[sandbox.index("--user") + 1], "10000:10000")
        self.assertEqual(inkbox[inkbox.index("--user") + 1], "10001:10001")
        self.assertEqual(inkbox[inkbox.index("--group-add") + 1], "10010")
        self.assertEqual(checkbox[checkbox.index("--user") + 1], "10002:10010")
        self.assertNotIn("--group-add", sandbox)

    def test_worker_channel_is_distinct_and_read_only_to_inkbox(self):
        volumes = BoundaryVolumes("workspace", "home", "tmp", "inkbox", "rules", "checkbox", "relay", "channel", "gateway", "worker")
        from maple.sandbox import boundary_sandbox_command
        sandbox = boundary_sandbox_command("maple:local", volumes, ["python3"])
        inkbox = inkbox_command("maple:local", volumes, ["python3"])
        checkbox = checkbox_command("maple:local", volumes, ["python3"])
        self.assertEqual(sandbox[sandbox.index('--group-add') + 1], '10010')
        self.assertIn('type=volume,source=worker,target=/worker,volume-nocopy', sandbox)
        self.assertIn('type=volume,source=worker,target=/worker,readonly,volume-nocopy', inkbox)
        self.assertFalse(any('source=worker,' in part for part in checkbox))
        with self.assertRaises(ValueError):
            sandbox_command('maple:local', 'workspace', 'home', 'tmp', ['python3'], relay='channel', worker_channel='channel')


if __name__ == "__main__":
    unittest.main()
