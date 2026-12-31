import base64
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from secure_share import firewall
from secure_share.ethernet import AdapterState


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.cable = AdapterState("USB Ethernet", 3, 6, True, True, (("169.254.52.43", 16),))
        self.plan = firewall.plan_for_adapter(sys.executable, 43123, self.cable)

    def test_only_connected_physical_ethernet_can_be_configured(self):
        for state in (AdapterState("Virtual", 9, 6, True, False, (("169.254.1.2", 16),)),
                      AdapterState("Wi-Fi", 8, 71, True, True, (("192.168.1.2", 24),)),
                      AdapterState("Cable", 3, 6, False, True, ()),
                      AdapterState("Cable", 3, 6, True, True, ())):
            with self.assertRaises(ValueError):
                firewall.plan_for_adapter(sys.executable, 43123, state)

    def test_existing_static_address_is_not_modified(self):
        static = AdapterState("Ethernet", 3, 6, True, True, (("192.168.50.1", 24),))
        plan = firewall.plan_for_adapter(sys.executable, 43123, static)
        script = firewall.powershell_script(plan, "install", Path("result.json"))
        self.assertNotIn("New-NetIPAddress", script)
        self.assertNotIn("Set-NetIPInterface", script)
        self.assertNotIn("Set-DnsClientServerAddress", script)

    def test_rule_scope_and_idempotency_are_in_elevated_script(self):
        script = firewall.powershell_script(self.plan, "install", Path("result.json"))
        for required in ("-Program", "-Protocol UDP -LocalPort 5353", "-Protocol TCP -LocalPort 43123",
                         "-InterfaceAlias 'USB Ethernet'", "-Profile Public,Private",
                         "-RemoteAddress LocalSubnet", "-PolicyStore PersistentStore",
                         "Test-ExpectedRule", "Get-NetFirewallRule -PolicyStore ActiveStore"):
            self.assertIn(required, script)
        self.assertIn("Rule belongs to another executable; no changes made", script)
        self.assertNotIn("Set-NetFirewallProfile", script)
        self.assertNotIn("Set-NetConnectionProfile", script)

    def test_cleanup_targets_only_managed_group(self):
        script = firewall.powershell_script(self.plan, "remove", Path("result.json"))
        self.assertIn(f"-Group '{self.plan.group}'", script)
        self.assertIn(firewall.RULE_MARKER, script)
        self.assertIn("Rule belongs to another executable; no changes made", script)
        self.assertNotIn("Get-NetFirewallRule -All", script)

    @unittest.skipUnless(sys.platform == "win32", "PowerShell syntax check requires Windows")
    def test_generated_powershell_parses_without_running(self):
        parser = ("$tokens=$null; $errors=$null; "
                  "[System.Management.Automation.Language.Parser]::ParseInput(" 
                  "[Console]::In.ReadToEnd(),[ref]$tokens,[ref]$errors) | Out-Null; "
                  "$errors | ForEach-Object { $_.Message }; if ($errors.Count) { exit 1 }")
        for action in ("install", "remove"):
            script = firewall.powershell_script(self.plan, action, Path("result.json"))
            result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", parser],
                                    input=script, text=True, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_uac_cancellation_returns_without_firewall_change(self):
        with patch.object(firewall.sys, "platform", "win32"):
            ok, message = firewall.run_with_consent(self.plan, "install", launcher=lambda _exe, _args: 5)
        self.assertFalse(ok)
        self.assertIn("cancelled", message)

    def test_helper_reports_firewall_failure(self):
        def launcher(_exe, args):
            encoded = args.split()[-1]
            script = base64.b64decode(encoded).decode("utf-16le")
            result = re.search(r"\$resultPath = '([^']+)'", script).group(1)
            Path(result).write_text(json.dumps({"ok": False, "message": "Access denied"}), encoding="utf-8")
            return 33
        with patch.object(firewall.sys, "platform", "win32"):
            ok, message = firewall.run_with_consent(self.plan, "install", launcher=launcher)
        self.assertFalse(ok)
        self.assertEqual(message, "Access denied")


if __name__ == "__main__":
    unittest.main()
