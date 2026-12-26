"""Check certificate validity, expiry and negotiated TLS version for one or more hosts."""
import argparse
import socket
import ssl
import sys
from datetime import datetime, timezone


def evaluate(cert, version, now=None, warn_days=30):
    """Turn a verified certificate (ssl.getpeercert format) into a result."""
    now = now or datetime.now(timezone.utc)
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - now).days
    issuer = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    problems = []
    if expires <= now:
        problems.append("certificate has expired")
    elif days < warn_days:
        problems.append(f"certificate expires in {days} day(s)")
    if version not in ("TLSv1.2", "TLSv1.3"):
        problems.append(f"outdated protocol {version}")
    return {"expires": expires.date().isoformat(), "days_left": days, "protocol": version,
            "issuer": issuer.get("organizationName", issuer.get("commonName", "unknown")), "problems": problems}


def check(host, port=443, timeout=8, warn_days=30):
    context = ssl.create_default_context()  # verifies the chain and the hostname
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                return evaluate(tls.getpeercert(), tls.version(), warn_days=warn_days)
    except ssl.SSLCertVerificationError as exc:
        return {"problems": [f"verification failed: {exc.verify_message}"]}
    except OSError as exc:
        return {"problems": [f"connection failed: {exc}"]}


def parse_target(text):
    host, sep, port = text.rpartition(":")
    if not sep:
        return text, 443
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise argparse.ArgumentTypeError(f"invalid target: {text}")
    return host, int(port)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("targets", nargs="+", type=parse_target, metavar="host[:port]")
    p.add_argument("--warn-days", type=int, default=30)
    a = p.parse_args(argv)
    bad = False
    for host, port in a.targets:
        r = check(host, port, warn_days=a.warn_days)
        bad |= bool(r["problems"])
        detail = f" {r['protocol']}, issuer {r['issuer']}, expires {r['expires']}" if "expires" in r else ""
        print(f"[{'FAIL' if r['problems'] else 'OK'}] {host}:{port}{detail}")
        for problem in r["problems"]:
            print(f"  - {problem}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
