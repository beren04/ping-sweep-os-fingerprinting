#!/usr/bin/env python3
"""Authorized-network IPv4 ping sweep with conservative TTL-based OS hints."""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import logging
import platform
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from pathlib import Path

LOGGER = logging.getLogger(__name__)
TTL_PATTERN = re.compile(r"ttl[= ](\d+)", re.IGNORECASE)
TIME_PATTERN = re.compile(r"time[=<]([\d.]+)\s*ms", re.IGNORECASE)


@dataclass(frozen=True)
class HostResult:
    ip: str
    ttl: int | None
    os_hint: str
    latency_ms: float | None


def ttl_os_hint(ttl: int | None) -> str:
    """Return a deliberately conservative OS-family hint from an observed TTL."""
    if ttl is None or not 1 <= ttl <= 255:
        return "Unknown"
    if ttl <= 64:
        return "Linux/Unix likely"
    if ttl <= 128:
        return "Windows likely"
    return "Network device/Unix likely"


def ping_command(ip: ipaddress.IPv4Address, timeout: float, system: str | None = None) -> list[str]:
    """Build a one-packet ping command for macOS, Linux, or Windows."""
    system = (system or platform.system()).lower()
    timeout_ms = max(1, round(timeout * 1000))
    if system == "darwin":
        return ["ping", "-c", "1", "-W", str(timeout_ms), str(ip)]
    if system == "windows":
        return ["ping", "-n", "1", "-w", str(timeout_ms), str(ip)]
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout))), str(ip)]


def parse_ping_output(ip: ipaddress.IPv4Address, output: str) -> HostResult:
    ttl_match = TTL_PATTERN.search(output)
    time_match = TIME_PATTERN.search(output)
    ttl = int(ttl_match.group(1)) if ttl_match else None
    latency = float(time_match.group(1)) if time_match else None
    return HostResult(str(ip), ttl, ttl_os_hint(ttl), latency)


def ping_host(ip: ipaddress.IPv4Address, timeout: float) -> HostResult | None:
    """Ping one IPv4 address; non-responses are not reported as hosts."""
    try:
        completed = subprocess.run(ping_command(ip, timeout), capture_output=True, text=True, timeout=timeout + 2, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        LOGGER.debug("Ping failed for %s: %s", ip, exc)
        return None
    if completed.returncode != 0:
        LOGGER.debug("No ICMP response from %s", ip)
        return None
    return parse_ping_output(ip, completed.stdout)


def excluded_addresses(values: list[str]) -> set[ipaddress.IPv4Address]:
    excluded: set[ipaddress.IPv4Address] = set()
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid exclusion: {value}") from exc
        if network.version != 4:
            raise ValueError(f"Only IPv4 exclusions are supported: {value}")
        excluded.update(network)
    return excluded


def write_csv(path: Path, results: list[HostResult]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["ip", "ttl", "os_hint", "latency_ms"])
        writer.writeheader()
        writer.writerows(asdict(result) for result in results)


def write_json(path: Path, subnet: str, results: list[HostResult]) -> None:
    report = {"subnet": subnet, "live_hosts": len(results), "hosts": [asdict(result) for result in results]}
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def print_results(results: list[HostResult], color: bool) -> None:
    title = "Live hosts"
    if color:
        title = f"\033[1;36m{title}\033[0m"
    print(f"\n{title}\n{'IP':<16} {'TTL':<6} {'Latency':<12} OS hint\n" + "-" * 66)
    for item in results:
        ttl = str(item.ttl) if item.ttl is not None else "-"
        latency = f"{item.latency_ms:.2f} ms" if item.latency_ms is not None else "-"
        print(f"{item.ip:<16} {ttl:<6} {latency:<12} {item.os_hint}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Use only on networks you own or are explicitly authorized to assess.")
    parser.add_argument("subnet", help="IPv4 CIDR, e.g. 192.168.1.0/24")
    parser.add_argument("--timeout", type=float, default=1.0, help="Seconds per host (default: 1)")
    parser.add_argument("--workers", type=int, default=32, help="Concurrent workers (default: 32)")
    parser.add_argument("--max-hosts", type=int, default=256, help="Safety scan limit (default: 256)")
    parser.add_argument("--exclude", action="append", default=[], metavar="IP_OR_CIDR", help="Exclude IP/CIDR; repeatable")
    parser.add_argument("--csv", type=Path, metavar="FILE", help="Write report to CSV")
    parser.add_argument("--json", type=Path, metavar="FILE", help="Write report to JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable terminal colors")
    parser.add_argument("--verbose", action="store_true", help="Show diagnostics")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s: %(message)s")
    if args.timeout <= 0 or args.workers <= 0 or args.max_hosts <= 0:
        print("timeout, workers, and max-hosts must be positive.", file=sys.stderr)
        return 2
    try:
        network = ipaddress.ip_network(args.subnet, strict=False)
        excluded = excluded_addresses(args.exclude)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if network.version != 4:
        print("Only IPv4 is supported.", file=sys.stderr)
        return 2
    hosts = [ip for ip in network.hosts() if ip not in excluded]
    if len(hosts) > args.max_hosts:
        print(f"Refusing to scan {len(hosts)} hosts; safety limit is {args.max_hosts}. Use a smaller subnet or raise --max-hosts in an approved scope.", file=sys.stderr)
        return 2
    print(f"Authorized scan: {network} | targets: {len(hosts)} | excluded: {len(excluded)}")
    results: list[HostResult] = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        for future in as_completed([executor.submit(ping_host, ip, args.timeout) for ip in hosts]):
            result = future.result()
            if result:
                results.append(result)
    results.sort(key=lambda item: ipaddress.ip_address(item.ip))
    print_results(results, color=sys.stdout.isatty() and not args.no_color)
    print(f"\nLive hosts found: {len(results)}")
    if args.csv:
        write_csv(args.csv, results)
        print(f"CSV report written: {args.csv}")
    if args.json:
        write_json(args.json, str(network), results)
        print(f"JSON report written: {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
