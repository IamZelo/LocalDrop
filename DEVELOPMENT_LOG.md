# Development log

## E01.1 — Ethernet reliability and network recovery

- Used Windows `GetIfEntry2` hardware and connector flags alongside the adapter interface type to distinguish cable Ethernet from virtual adapters. Included address-less adapters in snapshots so DHCP/APIPA initialization can be observed. Advertised physical cable IPv4 addresses in mDNS to distinguish peer cable endpoints from other APIPA endpoints.
- Bounded LAN connection attempts to four distinct endpoints and one TCP attempt per endpoint. Existing pre-offer fallback remains in the app; TLS identity and post-offer failures remain terminal.
- Added a debounced network monitor that recreates Zeroconf sockets and registration after interface or IPv4 changes, clearing stale discoveries and LAN route authorizations.
- Added bounded initialization polling and multi-endpoint fallback to the Ethernet debug sender. Isolated radio startup errors from an active LAN transfer.
- Added mocked regression tests for adapter classification, APIPA candidates, endpoint fallback, socket recreation, initialization and radio failure.

The prior E01 two-computer transfer was reported successful in both directions. E01.1 cable reconnect, virtual adapter and fallback scenarios remain to be checked on two Windows computers using the README steps.

On the current Windows host, an API snapshot identified `169.254.83.107` as **Tailscale** (interface index 49, type 53, virtual), `169.254.37.44` as **Ethernet** (index 21, type 6, physical, disconnected at inspection time), and the WSL and Hyper-V interfaces as virtual. This identifies the previously unknown local adapter on this host; it does not establish remote reachability or validate E01.1 transfers.

## E02 — network assistance and transport visibility

The user reports subsequent E01.1 physical tests passed for bidirectional Ethernet, cable hotplug, mDNS socket recreation, GUI route selection, and operation despite Wi-Fi Direct startup failure. The earlier Tailscale address identification is confirmed.

- Added Ethernet readiness states for cable, address assignment, discovery and TCP failure. Normal Windows DHCP/APIPA remains the preferred address setup. An assisted dialog explains missing addresses; no automatic static IP assignment was added because safe two-computer coordination and restoration are not available.
- Chose a stable Windows TCP listener port (43123, configurable by environment variable) so consented firewall rules survive normal restarts. The main app remains unprivileged. A separate UAC-approved PowerShell command creates or verifies only local, executable-bound, interface-bound, subnet-limited LocalDrop rules for UDP 5353 and the listener TCP port. A separate approved action removes only matching managed rules. Rules persist after an unexpected exit and are reconciled on the next approved setup.
- Classified both outgoing and incoming transfers after TLS setup from the actual socket address and adapter metadata. The GUI badge now shows Ethernet, Wi-Fi LAN, Wi-Fi Direct, or unknown LAN; sender and receiver progress include speed and remaining time. Transfer history records the method.
- Normal logging defaults to INFO; DEBUG is opt-in. Expected radio and connection failures have concise warnings, with tracebacks at DEBUG.
- Added mocked tests for readiness, rule scope, UAC cancellation, configuration failure, transport classification, GUI labels and existing transfer behavior. Privileged firewall operations and E02 two-computer acceptance were not executed during development.

Remaining limits: a LocalDrop rule can coexist with a broader user-created rule; LocalDrop never edits that rule. Organization policy may prevent local rules from taking effect. A cable with no Windows IPv4 address requires assisted network setup because LocalDrop cannot coordinate safe automatic static addresses. The consented rules are associated with the current Python executable path, so an interpreter-path change requires cleanup from the previous installation. Wi-Fi Direct startup failures remain transport-specific; after re-enabling Wi-Fi, restart the app to retry the radio backend.
