#!/usr/bin/env python3
"""Validate a generated, destination-scoped PF fixture without loading rules."""
import argparse
import ipaddress
import subprocess
import sys
import tempfile
from pathlib import Path

ALLOWED_V4 = ipaddress.ip_network("192.0.2.0/24")
ALLOWED_V6 = ipaddress.ip_network("2001:db8::/32")


def rules(ipv4, ipv6):
    v4 = ipaddress.ip_address(ipv4)
    v6 = ipaddress.ip_address(ipv6)
    if v4.version != 4 or v4 not in ALLOWED_V4 or v6.version != 6 or v6 not in ALLOWED_V6:
        raise ValueError("Both test addresses must belong to the documentation ranges.")
    return (
        "# Isolated lab destinations only. No live rules were installed.\n"
        f"block drop out quick inet to {v4}/32\n"
        f"block drop out quick inet6 to {v6}/128\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ipv4", default="192.0.2.14")
    parser.add_argument("--ipv6", default="2001:db8:14::14")
    args = parser.parse_args()
    rendered = rules(args.ipv4, args.ipv6)
    with tempfile.TemporaryDirectory(prefix="hide-pf-check-") as directory:
        config = Path(directory) / "pf.conf"
        config.write_text(rendered, encoding="utf-8")
        result = subprocess.run(["/sbin/pfctl", "-n", "-f", str(config)],
                                capture_output=True, text=True, timeout=5)
        if result.returncode:
            print("PF syntax validation failed.", file=sys.stderr)
            return 1
    print("PF accepted the scoped IPv4 and IPv6 rules. No rules were installed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"PF lab check failed: {error}", file=sys.stderr)
        raise SystemExit(1)
