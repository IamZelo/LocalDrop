"""Small sender and route inspector for direct Ethernet proof of concept."""

from __future__ import annotations

import argparse
import logging
import sys
import threading
from pathlib import Path

from .discovery import Discovery, DiscoveredPeer
from .ethernet import ethernet_addresses
from .identity import load_or_create_identity
from .network import InteractionCallbacks, NetworkManager
from .storage import LocalStore

logger = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect Ethernet peers or send one file over Ethernet")
    parser.add_argument("--peer", help="device ID shown by a scan")
    parser.add_argument("--send", type=Path, help="file to send to --peer; accept it in the receiver app")
    parser.add_argument("--scan-seconds", type=float, default=15)
    args = parser.parse_args(argv)
    if args.send and not args.peer:
        parser.error("--send requires --peer")
    if args.send and not args.send.is_file():
        parser.error("--send must name an existing regular file")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s | %(name)s | %(message)s")

    interfaces = ethernet_addresses()
    for item in interfaces:
        logger.info("Ethernet interface %s index=%d IPv4=%s/%d", item.name,
                    item.interface_index, item.address, item.prefix_length)
    if not interfaces:
        logger.error("No active Ethernet IPv4 interface found")
        return 1

    identity = load_or_create_identity()
    store = LocalStore(identity.device_id)
    finished = threading.Event()
    outcome = None

    def result(value) -> None:
        nonlocal outcome
        outcome = value
        finished.set()

    callbacks = InteractionCallbacks(
        lambda _peer, _files: None,
        logger.info,
        lambda progress: logger.info("Transfer %d%%", progress.percent),
        lambda _succeeded: None,
        result_finished=result,
    )
    network = NetworkManager(identity, store, callbacks)
    discovery = None
    try:
        discovered = threading.Event()
        peers: list[DiscoveredPeer] = []

        def on_change(current: list[DiscoveredPeer]) -> None:
            nonlocal peers
            peers = current
            discovered.set()

        discovery = Discovery(identity.device_id, identity.display_name, network.port,
                              identity.public_b64, on_change)
        discovered.wait(max(0, args.scan_seconds))
        discovered.clear()
        discovery.refresh()
        discovered.wait(1)
        for peer in peers:
            routes = discovery.routes_for(peer.device_id)
            for route in routes:
                logger.info("Peer %s id=%s endpoint=%s:%d local=%s interface_index=%s",
                            peer.display_name, peer.device_id, route.host, route.port,
                            route.local_interface, route.interface_index)
        if not args.send:
            return 0
        routes = discovery.routes_for(args.peer)
        ethernet_routes: list[DiscoveredPeer] = [route for route in routes if route.interface_index is not None]
        if not ethernet_routes:
            logger.error("No Ethernet route discovered for device ID %s", args.peer)
            return 1
        route = ethernet_routes[0]
        logger.info("Sending %s via local=%s interface_index=%d remote=%s:%d",
                    args.send, route.local_interface, route.interface_index, route.host, route.port)
        network.send_files(route, [args.send], expected_public_key=route.public_key,
                           local_address=route.local_interface)
        if not finished.wait(420):
            network.cancel_active_transfer()
            logger.error("Transfer did not finish before debug timeout")
            return 1
        return 0 if outcome and outcome.succeeded else 1
    finally:
        if discovery is not None:
            discovery.close()
        network.close()
        store.close()


if __name__ == "__main__":
    sys.exit(main())
