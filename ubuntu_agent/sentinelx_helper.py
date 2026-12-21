#!/usr/bin/python3
import ipaddress
import json
import os
import subprocess
import sys


def run(command: list[str]) -> dict:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return {"success": result.returncode == 0, "output": result.stdout, "error": result.stderr}


def validate_ip(value: str) -> str:
    ip = ipaddress.ip_address(value)
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        raise ValueError("protected IP")
    return str(ip)


def main() -> int:
    if os.geteuid() != 0:
        print("sentinelx helper must run as root", file=sys.stderr)
        return 1
    if len(sys.argv) != 3:
        print("usage: sentinelx_helper <block|unblock|status> <IP>", file=sys.stderr)
        return 2
    action = sys.argv[1]
    ip = validate_ip(sys.argv[2])
    if action == "block":
        command = [
            "ufw", "insert", "1", "deny", "from", ip,
            "to", "any", "port", "22", "proto", "tcp",
            "comment", "SentinelX",
        ]
    elif action == "unblock":
        command = ["ufw", "delete", "deny", "from", ip, "to", "any", "port", "22", "proto", "tcp"]
    elif action == "status":
        command = ["ufw", "status", "verbose"]
    else:
        print("unsupported action", file=sys.stderr)
        return 2
    result = run(command)
    print(json.dumps(result))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
