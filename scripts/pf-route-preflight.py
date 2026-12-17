#!/usr/bin/env python3
"""Read-only observations for planning a guard. This does not establish protection."""
import re
import subprocess


def assess(pf_info, pf_rules, route4, route6):
    findings = []
    status = re.search(r"(?m)^Status:\s*(Enabled|Disabled)\b", pf_info)
    if not status:
        findings.append("PF status unavailable; guard compatibility is unknown.")
    elif status.group(1) == "Enabled":
        findings.append("PF is enabled; existing rules, states and references require ownership review.")
    else:
        findings.append("PF is disabled; enabling it still requires a recoverable owned reference.")
    if not pf_rules.strip():
        findings.append("PF rules unavailable or empty; anchor reachability has not been verified.")
    elif not re.search(r'(?m)^anchor\s+"com\.apple/\*"', pf_rules):
        findings.append("Expected wildcard anchor not observed; guard anchor reachability is unknown.")
    else:
        findings.append("Wildcard anchor observed; ordering and guard reachability remain unverified.")
    for family, route in (("IPv4", route4), ("IPv6", route6)):
        interface = re.search(r"(?m)^\s*interface:\s*(\S+)", route)
        if not interface:
            findings.append(f"{family} default route unavailable; coverage is unverified.")
        elif interface.group(1).startswith("utun"):
            findings.append(f"{family} default uses an existing tunnel; avoid disrupting it.")
        else:
            findings.append(f"{family} default route observed; capture is unverified.")
    return findings


def read(command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=5,
                                stdin=subprocess.DEVNULL, check=False)
        return result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def main():
    info = read(["/sbin/pfctl", "-s", "info"])
    rules = read(["/sbin/pfctl", "-s", "rules"])
    route4 = read(["/sbin/route", "-n", "get", "default"])
    route6 = read(["/sbin/route", "-n", "get", "-inet6", "default"])
    print("Read-only preflight: protection and compatibility are not established.")
    for finding in assess(info, rules, route4, route6):
        print("- " + finding)


if __name__ == "__main__":
    main()
