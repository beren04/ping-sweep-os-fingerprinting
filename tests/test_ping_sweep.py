import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

import ping_sweep


class PingSweepTests(unittest.TestCase):
    def test_ttl_os_hints_are_conservative(self):
        self.assertEqual(ping_sweep.ttl_os_hint(64), "Linux/Unix likely")
        self.assertEqual(ping_sweep.ttl_os_hint(128), "Windows likely")
        self.assertEqual(ping_sweep.ttl_os_hint(255), "Network device/Unix likely")
        self.assertEqual(ping_sweep.ttl_os_hint(None), "Unknown")

    def test_parse_macos_ping_reply(self):
        result = ping_sweep.parse_ping_output(ipaddress.ip_address("192.168.1.10"), "64 bytes from 192.168.1.10: icmp_seq=0 ttl=64 time=1.234 ms")
        self.assertEqual(result.ttl, 64)
        self.assertEqual(result.latency_ms, 1.234)
        self.assertEqual(result.os_hint, "Linux/Unix likely")

    def test_exclusions_accept_ip_and_cidr(self):
        result = ping_sweep.excluded_addresses(["192.168.10.3", "192.168.10.8/30"])
        self.assertIn(ipaddress.ip_address("192.168.10.3"), result)
        self.assertIn(ipaddress.ip_address("192.168.10.9"), result)

    def test_json_report(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "report.json"
            item = ping_sweep.HostResult("192.168.1.1", 64, "Linux/Unix likely", 0.25)
            ping_sweep.write_json(destination, "192.168.1.0/24", [item])
            report = json.loads(destination.read_text())
        self.assertEqual(report["live_hosts"], 1)
        self.assertEqual(report["hosts"][0]["ip"], "192.168.1.1")


if __name__ == "__main__":
    unittest.main()
