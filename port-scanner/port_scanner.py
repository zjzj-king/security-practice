#!/usr/bin/env python3
"""TCP port scanner with banner grabbing (authorized testing only).

Usage:
    python3 port_scanner.py 127.0.0.1
    python3 port_scanner.py 192.168.1.1 --ports 22,80,443 --timeout 0.5
"""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                3306, 3389, 5432, 6379, 8080, 8443, 27017]


def scan_port(host: str, port: int, timeout: float) -> tuple[int, str] | None:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = ""
            try:
                sock.settimeout(timeout)
                banner = sock.recv(128).decode(errors="ignore").strip()
            except OSError:
                pass
            return port, banner
    except OSError:
        return None


def main() -> int:
    parser = argparse.ArgumentParser(description="TCP port scanner (authorized use only)")
    parser.add_argument("host", help="target host/IP you are authorized to test")
    parser.add_argument("--ports", help="comma-separated ports, default: common ports")
    parser.add_argument("--timeout", type=float, default=0.5)
    parser.add_argument("--workers", type=int, default=50)
    args = parser.parse_args()

    ports = ([int(p) for p in args.ports.split(",")] if args.ports else COMMON_PORTS)
    print(f"Scanning {args.host}: {len(ports)} ports ...")
    open_ports = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(scan_port, args.host, p, args.timeout) for p in ports]
        for fut in as_completed(futures):
            result = fut.result()
            if result:
                open_ports.append(result)
    for port, banner in sorted(open_ports):
        print(f"  {port}/tcp open" + (f"  banner: {banner[:80]}" if banner else ""))
    print(f"Done: {len(open_ports)} open port(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
