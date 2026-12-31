"""Consent-only, narrowly scoped Windows Firewall setup for a cable interface.

The GUI stays unprivileged. Only a user-approved PowerShell command is elevated;
it operates in the local PersistentStore and never changes network profiles.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .ethernet import AdapterState, IF_TYPE_ETHERNET_CSMACD

logger = logging.getLogger(__name__)
RULE_PREFIX = "LocalDrop.E02"
RULE_MARKER = "LocalDrop-managed Ethernet firewall rule (E02)"


@dataclass(frozen=True)
class FirewallPlan:
    program: str
    interface_index: int
    interface_alias: str
    port: int

    @property
    def group(self) -> str:
        fingerprint = hashlib.sha256(self.program.casefold().encode("utf-8")).hexdigest()[:12]
        return f"{RULE_PREFIX}.{fingerprint}"

    @property
    def tcp_name(self) -> str:
        return f"{self.group}.TCP"

    @property
    def mdns_name(self) -> str:
        return f"{self.group}.mDNS"


def plan_for_adapter(program: str, port: int, state: AdapterState | None) -> FirewallPlan:
    if state is None or not (state.physical and state.connected
            and state.interface_type == IF_TYPE_ETHERNET_CSMACD and state.addresses):
        raise ValueError("A connected physical Ethernet adapter with IPv4 is required")
    if not 1 <= port <= 65535:
        raise ValueError("Invalid LocalDrop listener port")
    program_path = Path(program).resolve()
    if not program_path.is_file() or program_path.suffix.lower() != ".exe":
        raise ValueError("A Windows executable path is required")
    return FirewallPlan(str(program_path), state.interface_index, state.name, port)


def _quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _system_powershell() -> str:
    directory = ctypes.create_unicode_buffer(260)
    if not ctypes.windll.kernel32.GetSystemDirectoryW(directory, len(directory)):
        raise OSError("Could not locate the Windows system directory")
    executable = Path(directory.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    if not executable.is_file():
        raise FileNotFoundError(executable)
    return str(executable)


def powershell_script(plan: FirewallPlan, action: str, result_path: Path) -> str:
    """Generate an elevated script that touches only this executable's rules."""
    if action not in {"install", "remove"}:
        raise ValueError("Unknown firewall action")
    program, alias, group = map(_quote, (plan.program, plan.interface_alias, plan.group))
    marker, result = _quote(RULE_MARKER), _quote(str(result_path))
    names = f"@({_quote(plan.mdns_name)}, {_quote(plan.tcp_name)})"
    install = f"""
$adapter = Get-NetAdapter -InterfaceIndex {plan.interface_index} -IncludeHidden -ErrorAction Stop
if (-not $adapter.HardwareInterface -or $adapter.Status -ne 'Up' -or $adapter.Name -ne {alias}) {{ throw 'Selected Ethernet adapter changed; retry setup' }}
$current = @(Get-NetFirewallRule -PolicyStore PersistentStore -Group {group} -ErrorAction SilentlyContinue)
foreach ($rule in $current) {{
    if ($rule.Description -ne {marker} -or $rule.Name -notin {names}) {{ throw 'Rule group contains an unrecognized rule; no changes made' }}
    if (($rule | Get-NetFirewallApplicationFilter).Program -ine {program}) {{ throw 'Rule belongs to another executable; no changes made' }}
}}
function Test-ExpectedRule($name, $protocol, $port) {{
    $rule = $current | Where-Object Name -EQ $name | Select-Object -First 1
    if (-not $rule -or $rule.Enabled -ne 'True' -or $rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow') {{ return $false }}
    $profile = $rule.Profile.ToString()
    if ($profile -notmatch 'Public' -or $profile -notmatch 'Private' -or $profile -match 'Domain') {{ return $false }}
    $app = $rule | Get-NetFirewallApplicationFilter
    $ports = $rule | Get-NetFirewallPortFilter
    $addresses = $rule | Get-NetFirewallAddressFilter
    $interfaces = $rule | Get-NetFirewallInterfaceFilter
    return ($app.Program -ieq {program} -and $ports.Protocol -eq $protocol -and
            $ports.LocalPort -eq [string]$port -and $addresses.RemoteAddress -contains 'LocalSubnet' -and
            $interfaces.InterfaceAlias -contains {alias})
}}
$valid = ($current.Count -eq 2 -and
          (Test-ExpectedRule {_quote(plan.mdns_name)} 'UDP' 5353) -and
          (Test-ExpectedRule {_quote(plan.tcp_name)} 'TCP' {plan.port}))
if (-not $valid) {{
    $current | Remove-NetFirewallRule -ErrorAction Stop
    New-NetFirewallRule -PolicyStore PersistentStore -Name {_quote(plan.mdns_name)} -DisplayName 'LocalDrop Ethernet discovery' -Group {group} -Description {marker} -Direction Inbound -Action Allow -Program {program} -Protocol UDP -LocalPort 5353 -InterfaceAlias {alias} -Profile Public,Private -RemoteAddress LocalSubnet -ErrorAction Stop | Out-Null
    New-NetFirewallRule -PolicyStore PersistentStore -Name {_quote(plan.tcp_name)} -DisplayName 'LocalDrop Ethernet transfer' -Group {group} -Description {marker} -Direction Inbound -Action Allow -Program {program} -Protocol TCP -LocalPort {plan.port} -InterfaceAlias {alias} -Profile Public,Private -RemoteAddress LocalSubnet -ErrorAction Stop | Out-Null
}}
$current = @(Get-NetFirewallRule -PolicyStore PersistentStore -Group {group} -ErrorAction SilentlyContinue)
if ($current.Count -ne 2 -or
    -not (Test-ExpectedRule {_quote(plan.mdns_name)} 'UDP' 5353) -or
    -not (Test-ExpectedRule {_quote(plan.tcp_name)} 'TCP' {plan.port})) {{ throw 'LocalDrop firewall rule verification failed' }}
$active = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name {names} -ErrorAction SilentlyContinue)
if ($active.Count -ne 2) {{ throw 'Local firewall rules are not active; organization policy may prevent them' }}
$message = if ($valid) {{ 'Existing LocalDrop rules verified' }} else {{ 'LocalDrop firewall rules installed and verified' }}
"""
    remove = f"""
$current = @(Get-NetFirewallRule -PolicyStore PersistentStore -Group {group} -ErrorAction SilentlyContinue)
foreach ($rule in $current) {{
    if ($rule.Description -ne {marker} -or $rule.Name -notin {names}) {{ throw 'Rule group contains an unrecognized rule; no changes made' }}
    if (($rule | Get-NetFirewallApplicationFilter).Program -ine {program}) {{ throw 'Rule belongs to another executable; no changes made' }}
}}
$current | Remove-NetFirewallRule -ErrorAction Stop
if (@(Get-NetFirewallRule -PolicyStore PersistentStore -Group {group} -ErrorAction SilentlyContinue).Count -ne 0) {{ throw 'Managed rules could not be removed' }}
$message = 'LocalDrop-managed rules removed'
"""
    return ("$ErrorActionPreference = 'Stop'\n"
            f"$resultPath = {result}\n"
            "try {\n" + (install if action == "install" else remove) +
            "@{ ok = $true; message = $message } | ConvertTo-Json -Compress | Set-Content -LiteralPath $resultPath -Encoding UTF8\n"
            "} catch {\n"
            "@{ ok = $false; message = $_.Exception.Message } | ConvertTo-Json -Compress | Set-Content -LiteralPath $resultPath -Encoding UTF8\n"
            "}\n")


def run_with_consent(plan: FirewallPlan, action: str, *,
                     launcher: Callable[[str, str], int] | None = None,
                     timeout: float = 90) -> tuple[bool, str]:
    """Call only after the GUI's explicit consent dialog; never on app startup."""
    if sys.platform != "win32":
        return False, "Windows Firewall setup is available only on Windows"
    descriptor, name = tempfile.mkstemp(prefix="localdrop-firewall-", suffix=".json")
    os.close(descriptor)
    result_path = Path(name)
    result_path.write_text('{"status":"pending"}', encoding="utf-8")
    script = powershell_script(plan, action, result_path)
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    parameters = subprocess.list2cmdline(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                                          "-EncodedCommand", encoded])
    try:
        executable = _system_powershell() if launcher is None else "powershell.exe"
        if launcher is None:
            shell_execute = ctypes.windll.shell32.ShellExecuteW
            shell_execute.restype = ctypes.c_void_p
            launched = int(shell_execute(None, "runas", executable, parameters, None, 0) or 0)
        else:
            launched = launcher(executable, parameters)
        if launched <= 32:
            logger.warning("Windows firewall setup was cancelled or denied (code %d)", launched)
            return False, "Administrator approval was cancelled or unavailable"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if result_path.exists():
                try:
                    payload = json.loads(result_path.read_text(encoding="utf-8-sig"))
                    if payload.get("status") == "pending":
                        time.sleep(0.2)
                        continue
                    ok, message = bool(payload["ok"]), str(payload["message"])
                except (OSError, ValueError, KeyError) as exc:
                    logger.debug("Waiting for complete firewall result: %s", exc)
                    time.sleep(0.2)
                    continue
                logger.info("Firewall setup result: %s", message) if ok else logger.warning("Firewall setup failed: %s", message)
                return ok, message
            time.sleep(0.2)
        return False, "Firewall setup did not return a result; check Windows Firewall and retry"
    finally:
        result_path.unlink(missing_ok=True)
