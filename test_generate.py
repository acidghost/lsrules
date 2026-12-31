import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from generate import build_rules, build_syncthing_rules, refresh

RELAYS = {"relays": [{"host": "relay.example.com", "state": "active"}]}
NODE = {"IPv4": "10.0.0.1", "IPv6": "2001:db8::1"}
DERP_MAP = {"Regions": {"1": {"Nodes": [NODE]}}}


class BuildRulesTest(unittest.TestCase):
    def test_scopes_both_services_to_the_feeds_and_rex(self):
        relays = [
            {"host": "relay-b.example.com", "state": "closing"},
            {"host": "Relay-A.example.com", "state": "active"},
            {"host": "relay-a.example.com", "state": "active"},
        ]
        nodes = [{"IPv4": "10.0.0.2", "IPv6": "2001:0db8::2"}, NODE]
        group = build_rules(
            {"relays": relays},
            {"Regions": {"1": {"Nodes": nodes[:1]}, "2": {"Nodes": nodes[1:]}}},
        )
        expected = {
            "action": "allow",
            "direction": "outgoing",
            "process": "identifier.AG92C3PT77/com.superlogical.rex.server",
        }
        hosts = {"remote-hosts": ["relay-a.example.com", "relay-b.example.com"]}
        addresses = {"remote-addresses": "10.0.0.1,10.0.0.2,2001:db8::1,2001:db8::2"}
        derp = {"protocol": "tcp", "ports": "443", "notes": "DERP"}
        stun = {"protocol": "udp", "ports": "3478", "notes": "STUN"}
        self.assertEqual(
            group["rules"],
            [
                {**expected, **hosts, **derp},
                {**expected, **hosts, **stun},
                {**expected, **addresses, **derp},
                {**expected, **addresses, **stun},
            ],
        )
        self.assertEqual(
            group,
            build_rules(
                {"relays": relays[::-1]}, {"Regions": {"1": {"Nodes": nodes[::-1]}}}
            ),
        )

    def test_rejects_empty_or_changed_feed(self):
        for feed in (None, {}, {"relays": {}}, {"relays": []}, {"relays": [None]}):
            with self.subTest(feed=feed), self.assertRaises(ValueError):
                build_rules(feed, DERP_MAP)

    def test_rejects_unexpected_state(self):
        for relay in (
            {"host": "relay.example.com"},
            {"host": "relay.example.com", "state": "unknown"},
        ):
            with self.subTest(relay=relay), self.assertRaises(ValueError):
                build_rules({"relays": [relay]}, DERP_MAP)

    def test_rejects_non_host_selectors(self):
        for host in (
            None,
            "",
            "*",
            "*.example.com",
            "relay.example.com:443",
            "relay.example.com,other.example.com",
            "relay..example.com",
        ):
            with self.subTest(host=host), self.assertRaises(ValueError):
                build_rules({"relays": [{"host": host, "state": "active"}]}, DERP_MAP)

    def test_rejects_empty_or_changed_derp_map(self):
        for derp_map in (
            None,
            {},
            {"Regions": []},
            {"Regions": {}},
            {"Regions": {"1": None}},
            {"Regions": {"1": {"Nodes": []}}},
            {"Regions": {"1": {"Nodes": [None]}}},
        ):
            with self.subTest(derp_map=derp_map), self.assertRaises(ValueError):
                build_rules(RELAYS, derp_map)

    def test_rejects_non_address_selectors(self):
        for change in (
            {"IPv4": None},
            {"IPv4": "any"},
            {"IPv4": "10.0.0.0/8"},
            {"IPv4": "10.0.0.1-10.0.0.9"},
            {"IPv4": "2001:db8::1"},
            {"IPv6": "10.0.0.1"},
            {"IPv6": "fe80::1%en0"},
        ):
            derp_map = {"Regions": {"1": {"Nodes": [{**NODE, **change}]}}}
            with self.subTest(change=change), self.assertRaises(ValueError):
                build_rules(RELAYS, derp_map)


class BuildSyncthingRulesTest(unittest.TestCase):
    def test_keeps_exact_host_port_pairs(self):
        feed = {
            "relays": [
                {"url": "relay://10.0.0.2:22067/?id=first"},
                {"url": "relay://10.0.0.2:22067/?id=duplicate"},
                {"url": "relay://10.0.0.3:443/"},
                {"url": "relay://[2001:0db8::1]:22067/"},
                {"url": "relay://Relay.Example.com:8443/"},
            ]
        }
        group = build_syncthing_rules(feed)
        expected = {
            "action": "allow",
            "direction": "outgoing",
            "process": "path.opt/homebrew/Cellar/syncthing/*/bin/syncthing",
            "protocol": "tcp",
        }
        self.assertEqual(
            group["rules"],
            [
                dict(
                    expected,
                    ports="443",
                    notes="Relay pool lookup",
                    **{"remote-hosts": "relays.syncthing.net"},
                ),
                dict(expected, ports="443", **{"remote-addresses": "10.0.0.3"}),
                dict(expected, ports="8443", **{"remote-hosts": ["relay.example.com"]}),
                dict(
                    expected,
                    ports="22067",
                    **{"remote-addresses": "10.0.0.2,2001:db8::1"},
                ),
            ],
        )
        self.assertEqual(group, build_syncthing_rules({"relays": feed["relays"][::-1]}))

    def test_rejects_malformed_relay_urls(self):
        for url in (
            None,
            "https://relay.example.com:443/",
            "relay://relay.example.com/",
            "relay://relay.example.com:0/",
            "relay://relay.example.com:65536/",
            "relay://*.example.com:22067/",
            "relay://user@relay.example.com:443/",
            "relay://[2001:db8::1]junk:443/",
            "relay://[fe80::1%25en0]:443/",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                build_syncthing_rules({"relays": [{"url": url}]})

    def test_rejects_empty_feed(self):
        with self.assertRaises(ValueError):
            build_syncthing_rules({"relays": []})


class RefreshTest(unittest.TestCase):
    def test_invalid_feed_preserves_previous_file(self):
        relays, derp_map, empty = map(json.dumps, (RELAYS, DERP_MAP, {}))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "relays.lsrules"
            output.write_text("previous rules\n", encoding="utf-8")
            for build, feeds in (
                (build_rules, [empty, derp_map]),
                (build_rules, [relays, empty]),
                (build_syncthing_rules, [empty]),
            ):
                responses = [io.BytesIO(feed.encode()) for feed in feeds]
                with (
                    self.subTest(build=build, feeds=feeds),
                    patch("generate.urlopen", side_effect=responses),
                    self.assertRaises(SystemExit),
                ):
                    refresh(["https://example.com/feed"] * len(feeds), output, build)
                self.assertEqual(output.read_text(encoding="utf-8"), "previous rules\n")


if __name__ == "__main__":
    unittest.main()
