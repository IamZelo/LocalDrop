# Local Secure Share

A local file-sharing application for Windows 11, macOS, and Linux. It discovers peers on the existing LAN immediately. Windows can fall back to in-process Python WinRT Wi-Fi Direct for another Windows peer; macOS and Linux are strictly LAN-only. Bluetooth is not used. There is no internet relay, cloud service, or account server.

## E01: direct Ethernet proof of concept

The existing LAN transfer listener and TLS protocol already work over a reachable Ethernet IPv4 address. On Windows, LocalDrop now detects active Ethernet adapters, advertises their IPv4 addresses (including `169.254.x.x`), and prefers a matching Ethernet route. The outgoing socket binds to that address and interface index even if Wi-Fi remains connected. This stage assumes both computers already have valid IPv4 connectivity; it does not configure addresses.

Manual check with two Windows computers:

1. Connect them with an Ethernet cable. Keep Wi-Fi on if you want to test route selection. Use `Get-NetAdapter` and `Get-NetIPAddress -AddressFamily IPv4` in PowerShell on both PCs to identify the Ethernet adapter and its address. If Windows does not assign usable addresses, configure addresses on the same subnet manually for E01, such as `192.168.50.1/24` and `192.168.50.2/24`.
2. Confirm each PC can reach the other's Ethernet address with `ping <other-Ethernet-IP>`. Allow the app's inbound traffic on the Ethernet network profile in Windows Firewall, including mDNS (UDP 5353) and its logged TCP listening port. Keep the firewall enabled.
3. Install dependencies and run `python main.py` on the receiving PC. Run `python -m secure_share.ethernet_debug` on the sender to list detected Ethernet addresses, discovered peer IDs, and available routes. If the peer is not listed, check the addresses and firewall, then retry.
4. Run `python -m secure_share.ethernet_debug --peer <receiver-device-ID> --send <path-to-file>` on the sender. Accept the offer in the receiver app. You can also send from the normal app by staging the file and selecting the discovered peer.
5. Check the sender log for `Sending ... via local=... interface_index=...` and `TCP connected local=...`. The local address must match the sender's Ethernet address. Compare `Get-FileHash -Algorithm SHA256 <original-file>` with `Get-FileHash -Algorithm SHA256 <received-file>` on the two PCs. Repeat with Wi-Fi connected to confirm the Ethernet route remains selected, then try an existing wireless transfer.

The debug sender uses the existing discovery, identity, TLS transfer, and receiver approval code. It does not provide an incoming approval prompt; run the normal app on the receiver. The initial E01 transfer was confirmed on two Windows computers in both directions; the E01.1 recovery scenarios below still need physical validation.

## E01.1: Ethernet recovery validation

LocalDrop now marks Ethernet as preferred only when Windows reports a hardware interface with a connector. USB Ethernet is eligible; virtual Ethernet, WSL, Hyper-V, Wi-Fi and Wi-Fi Direct adapters remain available through their existing transports but do not receive physical Ethernet priority. The mDNS advertisement lists the sender's physical Ethernet IPv4 addresses, so a receiver can distinguish a cable address from another APIPA address such as a VPN adapter. This hint guides route ranking; it is not authenticated proof of reachability or identity. A matching `/16` APIPA subnet supplies *candidates*, not proof of reachability. The sender tries up to four distinct LAN endpoints, each with an eight-second connection timeout, and moves on only after a TCP connection failure before the offer. TLS identity failures and failures after the offer do not trigger endpoint fallback. The debug sender follows the same rule but considers only endpoints advertised as physical Ethernet by a current-version peer.

The discovery worker checks the adapter and IPv4 snapshot every three seconds. After a change remains stable for two seconds, it clears stale peer endpoints, closes the old Zeroconf browser and sockets, and registers a fresh service. A connected physical Ethernet adapter without IPv4 is logged as initializing; the debug CLI waits up to 20 seconds for Windows to assign DHCP or APIPA. LocalDrop does not configure Windows networking. An active file socket is not closed by a discovery restart. Radio startup errors leave LAN discovery and transfer available.

Run these checks on **both Windows PCs** with the same LocalDrop version. The following are manual acceptance steps, not automated test results:

1. In PowerShell, run `Get-NetAdapter -IncludeHidden | Format-Table Name,ifIndex,InterfaceDescription,Status` and `Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength`. Keep WSL and Hyper-V adapters enabled if present. Connect the cable and identify each physical Ethernet IPv4 address. Windows may take several seconds to assign `169.254.x.x`.
2. Start `python main.py` on both PCs. Run `python -m secure_share.ethernet_debug --scan-seconds 20` on either PC and check that the physical Ethernet address, peer device ID and eligible route appear. The interface index and source address in the send log must match the physical cable adapter, even with virtual adapters present.
3. Stage a file and select the peer in the app, accept on the receiver, then repeat in the opposite direction. For a CLI send, run `python -m secure_share.ethernet_debug --peer <receiver-device-ID> --send <path-to-file>` and accept in the receiver app. Compare `Get-FileHash -Algorithm SHA256 <original-file>` with `Get-FileHash -Algorithm SHA256 <received-file>`.
4. With both apps still open, unplug the cable, reconnect it and repeat a transfer. Separately, start both apps before connecting the cable; connect it and wait for the new peer route to appear. Check logs for `Network configuration changed` and `Recreating mDNS sockets` without restarting the app.
5. Enable Wi-Fi while Ethernet remains connected and repeat the transfer. The `TCP connected local=...` log should still show the cable address. Disconnect the cable and verify a normal same-network Wi-Fi transfer still works.
6. To exercise endpoint fallback, keep a peer advertisement with two observed APIPA endpoints where one is unreachable. Send once and check that the log shows the failed endpoint followed by `trying` the other endpoint; confirm no endpoint is attempted twice. A subnet match alone does not guarantee this scenario, so note which remote adapter owns each address.
7. If the radio backend reports `ABORTED` or a startup timeout, confirm the radio is marked unavailable and repeat an Ethernet transfer. Do not change firewall rules or network profiles for this check; record any existing firewall blocks separately.

Automated checks: `python -m unittest discover -s tests -v` and `python -m compileall -q secure_share tests`. Physical behavior after network reconfiguration still needs the above two-PC validation.

## Setup on both computers

Use Python 3.12 or newer and install the same application version on both computers.

### Windows

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

### macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

Keep Wi-Fi enabled and the application open on both computers. On Windows, the packaged manifest declares the Wi-Fi Direct device capability. macOS and Linux never load WinRT or start wireless-direct discovery.

Allow this Python executable's inbound connections in Windows Firewall on the network profile used by the Wi-Fi Direct interface. The application logs its actual listening port at startup. Do not disable the firewall. Windows Mobile Hotspot can interfere with Wi-Fi Direct; turn it off when diagnosing connection failures.

## Transfer flow

1. Drop or add files.
2. Select a computer in the merged nearby-device list. LAN and Wi-Fi Direct observations are grouped by application identity.
3. The route policy is LAN first, then (for two capable Windows peers only) Wi-Fi Direct. Fallback is permitted only after a pre-offer connection failure.
4. The receiver sees filenames and sizes and chooses **Accept** or **Deny**. The sender allows five minutes for approval.
5. Accepted files stream over TLS 1.3 into Downloads, with SHA-256 verification. Existing files are given unique destination names.

Wi-Fi Direct advertisements carry the current file-server port, rotating session token, application identity, and public key. They contain no files or private keys. Incomplete advertisements are ignored; the application never guesses a fallback port. The outgoing socket binds to the local address supplied by the Wi-Fi Direct connection.

Only the selected outgoing transfer can start sending. Incoming links and duplicate or expired connection events cannot send staged files. The application limits connection negotiation to 90 seconds, TCP/TLS operations to 20 seconds, and file-stream inactivity to 60 seconds. Native radio failures and network failures include phase and endpoint details in the console.

## Diagnostics and validation

```powershell
python -m secure_share.diagnostics
python -m unittest discover -s tests -v
```

The diagnostic command reports mDNS interfaces and, on Windows, publisher status, nearby endpoints, and native errors. On macOS it reports that Wi-Fi Direct is not applicable without importing WinRT. The tests cover protocol validation, route policy, and application control flow with GUI, cryptography, and native boundaries mocked where needed; they do not prove a physical wireless connection works.

Hardware acceptance checklist:

- Run with Bluetooth disabled on both PCs; discover each other by hostname.
- Transfer a small file and a large file in each direction; compare hashes.
- Wait over 20 seconds before accepting; verify success and the Downloads destination.
- Deny a transfer; verify no file is written.
- Retry after a failed connection and after completing a transfer.
- Stage files on the receiver; accepting an incoming transfer must not send them back.
- Interrupt Wi-Fi or deny firewall access; verify a bounded failure with an actionable status and console traceback.

## Security boundaries

Transfers use TLS 1.3 with the discovered public key pinned to the server certificate, and signed file offers. Previously trusted key changes and blocked devices are rejected. First-contact discovery is not independently authenticated: accepting a familiar hostname alone does not establish the owner's identity against an active attacker. This retains trust-on-first-use without an additional code prompt.

Incomplete files use a `.part` suffix and are removed on transfer failure. Device identities and history stay local; an OS-keychain fallback warning appears if secrets must be stored using local file permissions. No Bluetooth pairing, Bluetooth packages, or legacy radio helper is used by the application.
