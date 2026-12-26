"""Compare open TCP ports on your own private hosts with an allowlist.

Only loopback and private addresses are accepted. Scan systems you own or may test.
"""
import argparse
import ipaddress
import socket
import sys
from concurrent.futures import ThreadPoolExecutor

RISKY = {21: "FTP sends credentials in clear text", 23: "Telnet is unencrypted", 445: "SMB should not be widely exposed",
         2375: "Docker API without TLS gives root access", 3389: "RDP is a common ransomware entry point",
         6379: "Redis often has no authentication", 9200: "Elasticsearch often has no authentication",
         27017: "MongoDB often has no authentication"}
DEFAULT_PORTS = "21-23,25,53,80,110,143,443,445,1433,2375,3306,3389,5432,6379,8000,8080,8443,9200,27017"


def parse_ports(text):
    ports = set()
    for item in filter(None, text.split(",")):
        low, _, high = item.partition("-")
        first, last = int(low), int(high or low)
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"invalid port range: {item}")
        ports.update(range(first, last + 1))
    return sorted(ports)


def resolve_private(host):
    address = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    ip = ipaddress.ip_address(address.split("%")[0])
    if not (ip.is_private or ip.is_loopback) or ip.is_unspecified:
        raise ValueError(f"{host} resolves to {ip}, which is not a private address")
    return address


def is_open(address, port, timeout=0.5):
    try:
        with socket.create_connection((address, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan(address, ports, timeout=0.5):
    with ThreadPoolExecutor(max_workers=50) as pool:
        results = pool.map(lambda port: is_open(address, port, timeout), ports)
        return [port for port, is_up in zip(ports, results) if is_up]


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host", nargs="?", default="127.0.0.1")
    p.add_argument("--ports", default=DEFAULT_PORTS)
    p.add_argument("--allow", default="", help="ports that are expected to be open")
    a = p.parse_args(argv)
    try:
        address, ports, allowed = resolve_private(a.host), parse_ports(a.ports), set(parse_ports(a.allow))
    except (ValueError, OSError) as exc:
        p.error(str(exc))
    unexpected = 0
    for port in scan(address, ports):
        expected = port in allowed
        unexpected += not expected
        note = f" - {RISKY[port]}" if port in RISKY else ""
        print(f"[{'expected' if expected else 'UNEXPECTED'}] {port}/tcp open{note}")
    print(f"{len(ports)} port(s) checked, {unexpected} unexpected")
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
