# Development log

## E01.1 — Ethernet reliability and network recovery

- Used Windows `GetIfEntry2` hardware and connector flags alongside the adapter interface type to distinguish cable Ethernet from virtual adapters. Included address-less adapters in snapshots so DHCP/APIPA initialization can be observed. Advertised physical cable IPv4 addresses in mDNS to distinguish peer cable endpoints from other APIPA endpoints.
- Bounded LAN connection attempts to four distinct endpoints and one TCP attempt per endpoint. Existing pre-offer fallback remains in the app; TLS identity and post-offer failures remain terminal.
- Added a debounced network monitor that recreates Zeroconf sockets and registration after interface or IPv4 changes, clearing stale discoveries and LAN route authorizations.
- Added bounded initialization polling and multi-endpoint fallback to the Ethernet debug sender. Isolated radio startup errors from an active LAN transfer.
- Added mocked regression tests for adapter classification, APIPA candidates, endpoint fallback, socket recreation, initialization and radio failure.

The prior E01 two-computer transfer was reported successful in both directions. E01.1 cable reconnect, virtual adapter and fallback scenarios remain to be checked on two Windows computers using the README steps.

On the current Windows host, an API snapshot identified `169.254.83.107` as **Tailscale** (interface index 49, type 53, virtual), `169.254.37.44` as **Ethernet** (index 21, type 6, physical, disconnected at inspection time), and the WSL and Hyper-V interfaces as virtual. This identifies the previously unknown local adapter on this host; it does not establish remote reachability or validate E01.1 transfers.
