# Local Secure Share

A local file-sharing application for Windows 11, macOS, and Linux. It discovers peers on the existing LAN immediately. Windows can fall back to in-process Python WinRT Wi-Fi Direct for another Windows peer; macOS and Linux are strictly LAN-only. Bluetooth is not used. There is no internet relay, cloud service, or account server.

## E01: direct Ethernet proof of concept

The existing LAN transfer listener and TLS protocol already work over a reachable Ethernet IPv4 address. On Windows, LocalDrop now detects active Ethernet adapters, advertises their IPv4 addresses (including `169.254.x.x`), and prefers a matching Ethernet route. The outgoing socket binds to that address and interface index even if Wi-Fi remains connected. This stage assumes both computers already have valid IPv4 connectivity; it does not configure addresses.

Manual check with two Windows computers:

1. Connect them with an Ethernet cable. Keep Wi-Fi on if you want to test route selection. Use `Get-NetAdapter` and `Get-NetIPAddress -AddressFamily IPv4` in PowerShell on both PCs to identify the Ethernet adapter and its address. If Windows does not assign usable addresses, configure addresses on the same subnet manually for E01, such as `192.168.50.1/24` and `192.168.50.2/24`.
2. Confirm each PC can reach the other's Ethernet address with `ping <other-Ethernet-IP>`. Allow the app's inbound traffic on the Ethernet network profile in Windows Firewall, including mDNS (UDP 5353) and its logged TCP listening port. Keep the firewall enabled.
3. Install dependencies and run `python main.py` on the receiving PC. Run `python -m secure_share.ethernet_debug` on the sender to list detected Ethernet addresses, discovered peer IDs, and available routes. If the peer is not listed, check the addresses and firewall, then retry.
4. Run `python -m secure_share.ethernet_debug --peer <receiver-device-ID> --send <path-to-file>` on the sender. Accept the offer in the receiver app. You can also send from the normal app by staging the file and selecting the discovered peer.
5. Check the debug sender log for `Sending ... via local=... interface_index=...` and `Established Ethernet transfer connection`. For the normal app, set `$env:LOCALDROP_LOG_LEVEL = 'DEBUG'` before launch to see the socket's local address. That address must match the sender's Ethernet address. Compare `Get-FileHash -Algorithm SHA256 <original-file>` with `Get-FileHash -Algorithm SHA256 <received-file>` on the two PCs. Repeat with Wi-Fi connected to confirm the Ethernet route remains selected, then try an existing wireless transfer.

The debug sender uses the existing discovery, identity, TLS transfer, and receiver approval code. It does not provide an incoming approval prompt; run the normal app on the receiver. The initial E01 transfer was confirmed on two Windows computers in both directions. Subsequent E01.1 testing also confirmed cable hotplug, mDNS recovery and normal-GUI Ethernet transfers; endpoint-fallback scenarios should still be checked when reproducible.

## E01.1: Ethernet recovery validation

LocalDrop now marks Ethernet as preferred only when Windows reports a hardware interface with a connector. USB Ethernet is eligible; virtual Ethernet, WSL, Hyper-V, Wi-Fi and Wi-Fi Direct adapters remain available through their existing transports but do not receive physical Ethernet priority. The mDNS advertisement lists the sender's physical Ethernet IPv4 addresses, so a receiver can distinguish a cable address from another APIPA address such as a VPN adapter. This hint guides route ranking; it is not authenticated proof of reachability or identity. A matching `/16` APIPA subnet supplies *candidates*, not proof of reachability. The sender tries up to four distinct LAN endpoints, each with an eight-second connection timeout, and moves on only after a TCP connection failure before the offer. TLS identity failures and failures after the offer do not trigger endpoint fallback. The debug sender follows the same rule but considers only endpoints advertised as physical Ethernet by a current-version peer.

The discovery worker checks the adapter and IPv4 snapshot every three seconds. After a change remains stable for two seconds, it clears stale peer endpoints, closes the old Zeroconf browser and sockets, and registers a fresh service. A connected physical Ethernet adapter without IPv4 is logged as initializing; the debug CLI waits up to 20 seconds for Windows to assign DHCP or APIPA. LocalDrop does not configure Windows networking. An active file socket is not closed by a discovery restart. Radio startup errors leave LAN discovery and transfer available.

Run these checks on **both Windows PCs** with the same LocalDrop version. The following are manual acceptance steps, not automated test results:

1. In PowerShell, run `Get-NetAdapter -IncludeHidden | Format-Table Name,ifIndex,InterfaceDescription,Status` and `Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,InterfaceIndex,IPAddress,PrefixLength`. Keep WSL and Hyper-V adapters enabled if present. Connect the cable and identify each physical Ethernet IPv4 address. Windows may take several seconds to assign `169.254.x.x`.
2. Start `python main.py` on the receiving PC. Run `python -m secure_share.ethernet_debug --scan-seconds 20` on the sender **with its normal app closed** and check that the physical Ethernet address, peer device ID and eligible route appear. The debug CLI and normal app share one local identity and listener port, so run only one of them at a time on a PC. The interface index and source address in the send log must match the physical cable adapter, even with virtual adapters present.
3. Stage a file and select the peer in the app, accept on the receiver, then repeat in the opposite direction. For a CLI send, run `python -m secure_share.ethernet_debug --peer <receiver-device-ID> --send <path-to-file>` and accept in the receiver app. Compare `Get-FileHash -Algorithm SHA256 <original-file>` with `Get-FileHash -Algorithm SHA256 <received-file>`.
4. With both apps still open, unplug the cable, reconnect it and repeat a transfer. Separately, start both apps before connecting the cable; connect it and wait for the new peer route to appear. Check logs for `Network configuration changed` and `Recreating mDNS sockets` without restarting the app.
5. Enable Wi-Fi while Ethernet remains connected and repeat the transfer. With `LOCALDROP_LOG_LEVEL=DEBUG`, the `TCP connected local=...` log should still show the cable address. Disconnect the cable and verify a normal same-network Wi-Fi transfer still works.
6. To exercise endpoint fallback, keep a peer advertisement with two observed APIPA endpoints where one is unreachable. Send once and check that the log shows the failed endpoint followed by `trying` the other endpoint; confirm no endpoint is attempted twice. A subnet match alone does not guarantee this scenario, so note which remote adapter owns each address.
7. If the radio backend reports `ABORTED` or a startup timeout, confirm the radio is marked unavailable and repeat an Ethernet transfer. Do not change firewall rules or network profiles for this check; record any existing firewall blocks separately.

Automated checks: `python -m unittest discover -s tests -v` and `python -m compileall -q secure_share tests`. Repeat the above two-PC checks after changing network setup or transport behavior.

## E02: network assistance and actual transport

On Windows, LocalDrop uses TCP port **43123** by default so a user-approved firewall rule stays useful after a restart. Set `$env:LOCALDROP_LISTEN_PORT = '43124'` before `python main.py` to choose another port; approve updated rules through **Network help** if you change it. If the port is occupied, close the other LocalDrop instance or select another port. macOS and Linux continue using a dynamic listener port.

Windows normally assigns DHCP or a `169.254.x.x` APIPA address to a connected cable without LocalDrop changing network settings. **Network help** shows whether there is no adapter, no cable, an address still pending, or a discovered peer whose TCP connection failed. A failed connection only suggests a possible firewall problem; it does not prove one. If Windows never assigns an address, the dialog gives an assisted setup explanation. LocalDrop does not assign static IPs because the two computers cannot safely coordinate arbitrary addresses or restore user-managed settings without a reliable shared setup protocol.

**Allow LocalDrop through firewall…** appears only when a connected physical Ethernet adapter has IPv4. The app explains the proposed rules and asks for consent before Windows UAC. An elevated PowerShell command adds or verifies two *local* LocalDrop-managed inbound rules for the running Python executable on that adapter: UDP 5353 for mDNS and TCP 43123 (or the configured listener port), both limited to `LocalSubnet` and Public/Private profiles. The command does not enable SMB, Windows Network Discovery or ICMP, change a network profile, or touch policy-managed rules. If UAC is cancelled, transfer over existing routes remains available. **Remove LocalDrop rules…** removes only matching LocalDrop-managed rules for the current executable after a separate consent and UAC prompt. Rules persist after an app crash; the next approved setup reconciles obsolete rules for the same executable. If Python moves to a different path, use the old installation's cleanup action or remove its clearly named `LocalDrop.E02.*` rules manually. Organization policy may prevent local rules from becoming active; the setup reports that failure rather than overriding policy.

The transfer badge appears after an encrypted connection and identity check succeeds. It shows **Via Ethernet** when the established socket has direct-link evidence, **Via LAN** for router-based, wireless, mixed, or ambiguous LAN connections, and **Via Wi-Fi Direct** for an established Wi-Fi Direct session. Physical Ethernet remains a preferred route but does not by itself determine the label. Both sender and receiver show the method. Progress, speed and estimated time appear for both directions. Completed transfer history stores the method. `LOCALDROP_LOG_LEVEL=DEBUG` enables adapter details and tracebacks; normal `python main.py` uses INFO. For PowerShell: `$env:LOCALDROP_LOG_LEVEL = 'DEBUG'; python main.py`.

### E02 manual validation on two Windows PCs

Use the same E02 build on both computers. These steps have **not** been run as physical E02 acceptance tests:

1. On a fresh Windows installation with firewall enabled, run `Get-NetAdapter -Physical | Format-Table Name,ifIndex,Status` and `Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,InterfaceIndex,IPAddress`. Connect the cable and start `python main.py` on both PCs. Wait for DHCP or APIPA. No IP or UAC prompt should occur when a usable address appears.
2. If discovery or TCP fails, open **Network help** and **View diagnostics**. Confirm it names the connected cable and listener port. Choose **Allow LocalDrop through firewall…**, read the exact scope, approve the app dialog and then UAC. Confirm the app reports verification and retry discovery. Use `Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Group -like 'LocalDrop.E02.*' | Format-Table Name,Group,Enabled,Profile` to inspect the managed rules.
3. Repeat setup once and restart the app twice. Confirm there are exactly two managed rules for this Python executable and no duplicate names. Cancel a separate UAC prompt and confirm that existing rules and app transfers are unaffected.
4. Leave both apps running, disconnect and reconnect Ethernet, then repeat a transfer. Enable Wi-Fi while the cable remains connected and send again. Disconnect the cable and transfer over normal Wi-Fi LAN. If Wi-Fi Direct is available, test it separately. On each side, check the badge shows the actual method after connection, including after an endpoint fallback.
5. Transfer a large file in both directions. Check the live percentage, speed and remaining time, then compare `Get-FileHash -Algorithm SHA256 <original>` and `Get-FileHash -Algorithm SHA256 <received>`.
6. For a recoverable unreachable-endpoint check, keep both PCs on the same Wi-Fi LAN while the cable is connected, wait until both cable and Wi-Fi peer addresses are discovered, then unplug the sender's cable and immediately select the peer. If a valid Wi-Fi route remains, the badge should show **Via LAN**. A TLS identity failure or failure after approval must not resend automatically.
7. Select **Remove LocalDrop rules…**, approve the separate prompt and UAC, and verify the `LocalDrop.E02.*` rules for this executable are gone. Compare `Get-NetIPAddress -AddressFamily IPv4`, `Get-NetConnectionProfile`, and unrelated `Get-NetFirewallRule` entries before and after setup to confirm they were not changed.

Run `python -m unittest discover -s tests -v` and `python -m compileall -q secure_share tests` before the manual checks. Windows Network Discovery, SMB and ping responses are not prerequisites.

## E02.3: verified availability and transfer results

An mDNS announcement creates a route candidate, not an online device. A peer
appears in the available LAN list only after a short TCP/TLS connection to its
advertised listener proves that the selected local interface works and the
server certificate matches the advertised or previously trusted public key.
The client sends a 32-character random nonce in a `readiness_probe` control
frame and requires the matching `readiness_ack`. This operation is supported by
peers advertising `readiness_probe_v1`; older peers stay hidden until updated.
The receiver still checks route authorization before TLS. A probe creates no
file offer, approval dialog, or transfer history entry, and it can run while a
file transfer is active. Each check opens one short-lived TLS connection and
two small control frames. At most two checks run concurrently, using up to two
candidate routes per peer, a two-second timeout per route, a 45-second refresh
interval, a 60-second cache lifetime, and bounded retry backoff.

Network changes immediately invalidate affected verified routes and discard
results from previous discovery generations. Unaffected interfaces remain
usable. Windows physical link, operational state, IPv4 assignment, routes,
gateway, address duplicate-detection state, and address lifetime contribute to
readiness. A meaningful change has a three-second stabilization window,
configurable with `LOCALDROP_NETWORK_STABILIZE_SECONDS` (0.5–10 seconds).
Before sending, LocalDrop repeats the identity-checked probe on the selected
route. If the route disappears before offer approval, the pending request waits
up to 35 seconds for a fresh verified route and can be cancelled. Accepted
transfers are never automatically restarted. A stale address that Windows
continues to report as ready can remain visible until the next check; preflight
prevents sending an offer on that route. Wi-Fi Direct scan results appear as
separate **Connect** candidates because a usable endpoint exists only after
explicit session negotiation; they are never marked Online by the scan alone.

Transfers end in the inline status panel without completion popups. It retains
the last result until dismissed or the next transfer starts, including file
count/name, peer, direction, confirmed transport, actual bytes, final progress,
measured average streaming speed and data-transfer duration, and outcome.
Integrity verification remains enforced internally. Failed, cancelled, and declined transfers keep their
actual progress and reason. A completed receive offers **Open folder**.

To check E02.3 on two Windows computers while both apps remain open:

1. Connect through a router, wait for both peers to appear, and transfer in
   both directions. Confirm **LAN** and retained results with no completion
   popup.
2. Disconnect the router and connect direct Ethernet. Confirm affected peers
   disappear during DHCP/APIPA transition, then reappear after verification.
   Send immediately and confirm **Ethernet** on both ends.
3. Repeat rapid disconnect/reconnect, restore the router, and transfer again.
   Confirm an unaffected Wi-Fi peer stays available during Ethernet changes.
4. Decline, cancel, and fail an offer, then start another transfer without
   dismissing the prior result. Check final progress, reason, bytes, duration,
   speed, and receiver **Open folder** on success.

This host cannot establish the two-computer cable, router, or Wi-Fi Direct
scenarios alone. Keep firewall settings unchanged for this regression check.

## E02.2: network transition recovery

The discovery monitor watches connected interfaces, IPv4 assignments, and the
selected default route. A change makes the old interface authorization invalid
immediately and triggers one debounced mDNS restart after the address state
settles. If a physical cable is connected without IPv4 and no other interface
has an address, discovery waits up to 20 seconds for DHCP or APIPA. A transfer
request with no current LAN route waits asynchronously for fresh discovery for
up to 35 seconds, or uses an already available Wi-Fi Direct session; waiting
can be cancelled. Current LAN routes are recalculated
before each connection attempt, with at most four endpoints. TLS identity and
receiver approval failures do not trigger an automatic resend.

The three current transfer labels are **Ethernet**, **LAN**, and **Wi-Fi Direct**.
Both endpoints using APIPA on the established physical Ethernet socket is
treated as strong direct-link evidence. Other wired connections, including
router-based DHCP and ambiguous static addressing, display **LAN**. LocalDrop
does not probe the topology or change the transfer protocol for a label.

On **both Windows PCs**, install the current requirements and run this manual
acceptance sequence without restarting the app between network changes:

1. Start both applications with Ethernet disconnected. Connect both PCs through
   a router, wait for the peer row, and note each adapter's IPv4 address with
   `Get-NetIPAddress -AddressFamily IPv4`.
2. Send several files in each direction. Confirm completed transfers and **LAN**
   badges on both computers.
3. Disconnect the router cable and connect the PCs directly. Immediately select
   the previously seen peer while Windows assigns APIPA. Confirm the UI waits
   for Ethernet, an address, or the device without attempting the old address.
4. Cancel one waiting request. Start another, wait for fresh APIPA discovery,
   and confirm it resumes automatically and completes with **Ethernet** badges.
5. Repeat direct Ethernet transfers in both directions. Disconnect and reconnect
   the cable once, then transfer again without restarting either app.
6. Reconnect through the router. Confirm the new DHCP route appears, transfer
   again, and check that both badges return to **LAN**.
7. Transfer over ordinary Wi-Fi LAN, then over Wi-Fi Direct if its dependencies
   and hardware are available. Check the badge on both sides.
8. Leave both apps idle for at least six minutes and repeat a transfer.
9. Send a large file. Confirm completion on both sides and compare SHA256 hashes
   using `Get-FileHash` on each PC.
10. Record the actual outcomes, addresses, wait times, and any retries or
    failures. Keep firewall configuration unchanged during this regression check.

## Setup on both computers

Use Python 3.12 or newer and install the same application version on both computers.

E02.1 adds the Windows WinRT Foundation and Storage.Streams projections to
`requirements.txt`. The Storage.Streams package supplies the
`winrt.windows.storage` namespace used by Wi-Fi Direct buffers. On an existing
Windows environment, rerun `python -m pip install -r requirements.txt` on both
computers before starting the updated app. The declared WinRT 3.2.1 packages
provide Windows wheels for Python 3.12 and 3.14; the second computer's Python
3.12 installation still needs a local install check.

For E02.1 two-computer validation, send several files in succession in both
directions, then repeat after declining and cancelling an offer. Watch DEBUG
logs for authorization creation, renewal, expiry, and removal reasons. Unplug
and reconnect Ethernet during an active transfer and confirm the transfer
finishes and a later transfer uses a rediscovered route. Do not change firewall
configuration for this regression check.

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

For direct Ethernet firewall assistance, use **Network help** as described in E02. Wi-Fi Direct may still require a separately scoped inbound allowance on its Windows network profile. Do not disable the firewall. Windows Mobile Hotspot can interfere with Wi-Fi Direct; turn it off when diagnosing connection failures.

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
