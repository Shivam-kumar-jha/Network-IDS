#!/usr/bin/env python3
"""
gen_benign_pcap.py - build a capture of harmless traffic that looks suspicious.

Any alert on this capture is a false positive. The cases are chosen to be awkward:
ordinary traffic that shares a word, port or shape with an attack.

    python3 gen_benign_pcap.py -o ../data/benign.pcap
"""

from __future__ import annotations

import argparse
import os
import time

from gen_test_pcap import (
    MAC_CLIENT, MAC_SERVER, SYN, PcapWriter, Session, dns_query, eth, http_exchange, ipv4, tcp,
)
from gen_ot_pcap import modbus_session, read_holding, write_single

UA = b"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5)\r\n"


def get(w, src, dst, sport, path, host=b"www.example.com", extra=b"", ua=UA):
    http_exchange(w, src, dst, sport, b"GET " + path + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + ua + extra + b"\r\n")


def build(path: str) -> list[str]:
    w = PcapWriter(path, time.time() - 3600)
    cases: list[str] = []

    def case(name: str) -> None:
        cases.append(name)

    case("single-label DNS names (localhost, wpad, printer)")
    for i, name in enumerate(["localhost", "wpad", "printer"]):
        dns_query(w, "192.0.2.10", "192.0.2.1", 52000 + i, name, 300 + i)

    case("long but normal CDN and cloud DNS names")
    for i, name in enumerate([
        "d111111abcdef8.cloudfront.example.net",
        "ec2-203-0-113-25.ap-south-1.compute.example.com",
        "very-long-internal-service-name-for-billing.prod.example.com",
    ]):
        dns_query(w, "192.0.2.10", "192.0.2.1", 52100 + i, name, 320 + i)

    case("inbound request that mentions jndi in a normal header")
    get(w, "203.0.113.20", "192.0.2.10", 41000, b"/docs", extra=b"Referer: https://docs.example.com/java/jndi-tutorial\r\n")

    case("search text containing the words or, select and union")
    get(w, "203.0.113.21", "192.0.2.10", 41001, b"/search?q=credit%20union%20or%20bank")
    get(w, "203.0.113.21", "192.0.2.10", 41002, b"/search?q=select%20size%2010%20or%2011")

    case("a surname with an apostrophe")
    get(w, "203.0.113.22", "192.0.2.10", 41003, b"/people?name=O%27Reilly")

    case("four SSH connections in a minute from one administrator")
    for i in range(4):
        seg = tcp("203.0.113.30", "192.0.2.12", 56000 + i, 22, 3000 + i, 0, SYN)
        w.write(eth(MAC_SERVER, MAC_CLIENT) + ipv4("203.0.113.30", "192.0.2.12", 6, seg, 8100 + i), advance=10.0)

    case("outbound POST to a page about password resets, with no password in it")
    body = b"email=user%40example.com&topic=password+reset"
    http_exchange(
        w, "192.0.2.11", "198.51.100.44", 45500,
        b"POST /help HTTP/1.1\r\nHost: help.example.org\r\n" + UA +
        b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body,
    )

    case("operator screen polling a controller (Modbus reads)")
    modbus_session(w, "10.10.1.20", "10.10.2.5", 49000, [read_holding(i + 1, 0, 10) for i in range(5)])

    case("engineering workstation writing a set point (allowed host)")
    modbus_session(w, "10.10.1.10", "10.10.2.5", 49100, [write_single(1, 40, 1200)])

    w.close()
    return cases


def main() -> int:
    p = argparse.ArgumentParser(description="Build a capture of harmless traffic.")
    p.add_argument("-o", "--output", default="../data/benign.pcap")
    args = p.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    for c in build(args.output):
        print(f"  - {c}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
