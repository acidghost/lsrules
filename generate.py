import argparse
import ipaddress
import json
import re
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path
from typing import TypedDict
from urllib.parse import urlsplit
from urllib.request import urlopen

REX_FEED_URL = "https://relays.superlogical.com/v1/relays.json"
DERP_MAP_URL = "https://controlplane.tailscale.com/derpmap/default"
REX_PROCESS = "identifier.AG92C3PT77/com.superlogical.rex.server"
SYNCTHING_POOL_HOST = "relays.syncthing.net"
SYNCTHING_FEED_URL = f"https://{SYNCTHING_POOL_HOST}/endpoint/full"
SYNCTHING_PROCESS = "path.opt/homebrew/Cellar/syncthing/*/bin/syncthing"
HOST_LABEL = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII | re.IGNORECASE
)


Rule = dict[str, str | list[str]]


class RuleGroup(TypedDict):
    name: str
    description: str
    rules: list[Rule]


def feed_relays(feed: object) -> list[object]:
    relays = feed.get("relays") if isinstance(feed, dict) else None
    if not isinstance(relays, list) or not relays:
        raise ValueError("expected a nonempty relays list")
    return relays


def hostname(value: object) -> str:
    if not isinstance(value, str) or len(value) > 253:
        raise ValueError("invalid hostname")
    labels = value.split(".")
    if (
        len(labels) < 2
        or labels[-1].isdigit()
        or not all(map(HOST_LABEL.fullmatch, labels))
    ):
        raise ValueError("invalid hostname")
    return value.lower()


def node_addresses(node: object) -> tuple[str, str]:
    v4 = node.get("IPv4") if isinstance(node, dict) else None
    v6 = node.get("IPv6") if isinstance(node, dict) else None
    if not isinstance(v4, str) or not isinstance(v6, str) or "%" in v6:
        raise ValueError("expected IPv4 and IPv6 addresses")
    return str(ipaddress.IPv4Address(v4)), str(ipaddress.IPv6Address(v6))


def derp_map_addresses(derp_map: object) -> set[str]:
    regions = derp_map.get("Regions") if isinstance(derp_map, dict) else None
    if not isinstance(regions, dict) or not regions:
        raise ValueError("expected a nonempty regions map")
    addresses: set[str] = set()
    for region_id, region in regions.items():
        nodes = region.get("Nodes") if isinstance(region, dict) else None
        if not isinstance(nodes, list) or not nodes:
            raise ValueError(f"region {region_id}: expected a nonempty nodes list")
        for node in nodes:
            try:
                addresses.update(node_addresses(node))
            except ValueError as e:
                raise ValueError(f"region {region_id}: {e}") from e
    return addresses


def build_rules(feed: object, derp_map: object) -> RuleGroup:
    hosts = set()
    for i, relay in enumerate(feed_relays(feed)):
        if not isinstance(relay, dict) or relay.get("state") not in (
            "active",
            "closing",
        ):
            raise ValueError(f"relay {i}: expected an active or closing relay")
        try:
            hosts.add(hostname(relay.get("host")))
        except ValueError as e:
            raise ValueError(f"relay {i}: {e}") from e

    # Rex's built-in Tailscale node dials DERP map addresses without a DNS
    # lookup, so hostname rules don't match it.
    destinations: tuple[tuple[str, str | list[str]], ...] = (
        ("remote-hosts", sorted(hosts)),
        ("remote-addresses", ",".join(sorted(derp_map_addresses(derp_map)))),
    )
    return {
        "name": "Rex Server Tailscale relays",
        "description": f"Allows Rex Server to reach relays listed at {REX_FEED_URL} and {DERP_MAP_URL}.",
        "rules": [
            {
                "action": "allow",
                "process": REX_PROCESS,
                "direction": "outgoing",
                "protocol": protocol,
                "ports": port,
                selector: remote,
                "notes": service,
            }
            for selector, remote in destinations
            for protocol, port, service in (
                ("tcp", "443", "DERP"),
                ("udp", "3478", "STUN"),
            )
        ],
    }


def syncthing_endpoint(url: object) -> tuple[int, str, str]:
    if (
        not isinstance(url, str)
        or not url.lower().startswith("relay://")
        or any(char.isspace() for char in url)
    ):
        raise ValueError("expected a relay:// URL")
    parts = urlsplit(url)
    host, port = parts.hostname, parts.port
    if not host or not port or "%" in host:
        raise ValueError("expected a host and explicit port")
    authority_host = parts.netloc.rpartition(":")[0].lower()
    expected_host = f"[{host}]" if ":" in host else host
    if authority_host != expected_host:
        raise ValueError("invalid relay authority")

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return port, "remote-hosts", hostname(host)
    return port, "remote-addresses", str(address)


def build_syncthing_rules(feed: object) -> RuleGroup:
    destinations: defaultdict[tuple[int, str], set[str]] = defaultdict(set)
    for i, relay in enumerate(feed_relays(feed)):
        try:
            url = relay.get("url") if isinstance(relay, dict) else None
            port, selector, host = syncthing_endpoint(url)
        except ValueError as e:
            raise ValueError(f"relay {i}: {e}") from e
        destinations[port, selector].add(host)

    rule = {
        "action": "allow",
        "process": SYNCTHING_PROCESS,
        "direction": "outgoing",
        "protocol": "tcp",
    }
    rules: list[Rule] = [
        {
            **rule,
            "ports": "443",
            "remote-hosts": SYNCTHING_POOL_HOST,
            "notes": "Relay pool lookup",
        },
    ]
    for (port, selector), hosts in sorted(destinations.items()):
        values = sorted(hosts)
        remote = ",".join(values) if selector == "remote-addresses" else values
        rules.append({**rule, "ports": str(port), selector: remote})

    return {
        "name": "Syncthing public relays",
        "description": f"Allows Homebrew Syncthing to reach relays listed at {SYNCTHING_FEED_URL}.",
        "rules": rules,
    }


def fetch(url: str) -> object:
    with urlopen(url, timeout=30) as response:
        return json.load(response)


def refresh(urls: list[str], output: Path, build: Callable[..., RuleGroup]) -> None:
    try:
        group = build(*map(fetch, urls))
    except (OSError, ValueError) as e:
        raise SystemExit(f"Could not refresh {output.name}: {e}") from e

    temporary = output.with_suffix(".lsrules.tmp")
    temporary.write_text(json.dumps(group, indent=2) + "\n", encoding="utf-8")
    temporary.replace(output)


def main() -> None:
    parser = argparse.ArgumentParser(description="Refresh a Little Snitch relay group")
    parser.add_argument(
        "source", choices=("rex", "syncthing"), nargs="?", default="rex"
    )
    directory = Path(__file__).parent
    if parser.parse_args().source == "rex":
        refresh(
            [REX_FEED_URL, DERP_MAP_URL], directory / "rex-derp.lsrules", build_rules
        )
    else:
        refresh(
            [SYNCTHING_FEED_URL],
            directory / "syncthing-relays.lsrules",
            build_syncthing_rules,
        )


if __name__ == "__main__":
    main()
