# Ping Sweep + TTL OS Fingerprinting

Dependency-free Python CLI for an **authorized IPv4 ping sweep**. It discovers ICMP-responsive hosts and gives a cautious OS-family hint from the observed TTL.

> **Authorized use only.** Use only on networks you own or are explicitly authorized to assess. ICMP can be blocked, so no reply does not prove a host is offline. TTL is altered by routing and configuration; this is a heuristic, never a definitive OS identification.

## Features

- macOS, Linux, and Windows `ping` support
- Default 256-host safety limit and bounded concurrency
- TTL and latency extraction
- IP/CIDR exclusions
- CSV and JSON reporting
- Unit tests and GitHub Actions CI

## Quick start (macOS)

```bash
git clone https://github.com/YOUR-USERNAME/ping-sweep-os-fingerprinting.git
cd ping-sweep-os-fingerprinting
python3 ping_sweep.py 192.168.1.0/28 --exclude 192.168.1.1
```

Test just your own computer with:

```bash
python3 ping_sweep.py 127.0.0.1/32
```

## Usage

```text
python3 ping_sweep.py SUBNET [--timeout SECONDS] [--workers N] [--max-hosts N]
                      [--exclude IP_OR_CIDR] [--csv FILE] [--json FILE]
```

Example with reports:

```bash
mkdir -p reports
python3 ping_sweep.py 192.168.1.0/24 --exclude 192.168.1.1 \
  --workers 16 --csv reports/scan.csv --json reports/scan.json
```

## TTL interpretation

| Observed TTL | Hint |
|---:|---|
| 1–64 | Linux/Unix likely |
| 65–128 | Windows likely |
| 129–255 | Network device/Unix likely |

Each network hop generally decreases TTL. Treat the result as a helpful clue only.

## Test

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile ping_sweep.py
```

## Project structure

```text
.
├── .github/workflows/tests.yml
├── tests/test_ping_sweep.py
├── ping_sweep.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Publish to GitHub

1. Create an **empty** GitHub repository named `ping-sweep-os-fingerprinting` (do not add a README, license, or gitignore online).
2. In this folder, run:

```bash
git init
git add .
git commit -m "Build authorized ping sweep CLI"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/ping-sweep-os-fingerprinting.git
git push -u origin main
```

Replace `YOUR-USERNAME` with your GitHub username. The **Actions** tab will run tests after the push.

## Responsible use

Document your approved scope, use lower worker counts on fragile networks, and never scan public or third-party ranges without explicit permission.
