import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from generate import build_rules, build_syncthing_rules, refresh


class BuildRulesTest(unittest.TestCase):
    def test_scopes_both_services_to_the_feed_hosts_and_rex(self):
        feed = {
            "relays": [
                {"host": "relay-b.example.com", "state": "closing"},
                {"host": "Relay-A.example.com", "state": "active"},
                {"host": "relay-a.example.com", "state": "active"},
            ],
        }
        group = build_rules(feed)
        expected = {
            "action": "allow",
            "direction": "outgoing",
            "process": "identifier.AG92C3PT77/com.superlogical.rex.server",
            "remote-hosts": ["relay-a.example.com", "relay-b.example.com"],
        }
        self.assertEqual(
            group["rules"],
            [
                dict(expected, protocol="tcp", ports="443", notes="DERP"),
                dict(expected, protocol="udp", ports="3478", notes="STUN"),
            ],
        )
        self.assertEqual(group, build_rules({"relays": feed["relays"][::-1]}))

    def test_rejects_empty_or_changed_feed(self):
        for feed in (None, {}, {"relays": {}}, {"relays": []}, {"relays": [None]}):
            with self.subTest(feed=feed), self.assertRaises(ValueError):
                build_rules(feed)

    def test_rejects_unexpected_state(self):
        for relay in (
            {"host": "relay.example.com"},
            {"host": "relay.example.com", "state": "unknown"},
        ):
            with self.subTest(relay=relay), self.assertRaises(ValueError):
                build_rules({"relays": [relay]})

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
                build_rules({"relays": [{"host": host, "state": "active"}]})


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
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "relays.lsrules"
            output.write_text("previous rules\n", encoding="utf-8")
            for build in (build_rules, build_syncthing_rules):
                with (
                    self.subTest(build=build),
                    patch(
                        "generate.urlopen", return_value=io.BytesIO(b'{"relays": []}')
                    ),
                    self.assertRaises(SystemExit),
                ):
                    refresh("https://example.com/relays", output, build)
                self.assertEqual(output.read_text(encoding="utf-8"), "previous rules\n")


if __name__ == "__main__":
    unittest.main()
