#!/usr/bin/env python3
"""
gen_ot_pcap.py - build Modbus/TCP traffic to test the industrial (OT) rules.

Modbus is a common protocol for talking to industrial controllers. It has no
login, so anyone who can reach port 502 can read or change values. The rules
therefore ask who is sending a command, and which command it is.

Lab addresses:
    10.10.2.5   controller (PLC)
    10.10.1.10  engineering workstation, allowed to write
    10.10.1.20  operator screen (HMI), should only read
    10.10.1.66  a host that should not be talking to the controller

    python3 gen_ot_pcap.py -o ../data/ot.pcap --truth ../data/ot_truth.csv
"""

from __future__ import annotations

import argparse
import os
import struct
import time

from gen_test_pcap import PcapWriter, Session

PLC = "10.10.2.5"


def adu(tid: int, pdu: bytes, unit: int = 1) -> bytes:
    """Modbus/TCP header: transaction id, protocol id 0, length, unit id."""
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, unit) + pdu


# Each helper returns (request, response) for one transaction.
def read_holding(tid: int, addr: int, qty: int) -> tuple[bytes, bytes]:
    return (adu(tid, struct.pack("!BHH", 3, addr, qty)),
            adu(tid, struct.pack("!BB", 3, qty * 2) + b"\x00\x64" * qty))


def write_single(tid: int, addr: int, value: int) -> tuple[bytes, bytes]:
    pdu = struct.pack("!BHH", 6, addr, value)
    return adu(tid, pdu), adu(tid, pdu)


def write_coils(tid: int, addr: int, qty: int, data: bytes) -> tuple[bytes, bytes]:
    return (adu(tid, struct.pack("!BHHB", 15, addr, qty, len(data)) + data),
            adu(tid, struct.pack("!BHH", 15, addr, qty)))


def diagnostic(tid: int, sub: int) -> tuple[bytes, bytes]:
    pdu = struct.pack("!BHH", 8, sub, 0)
    return adu(tid, pdu), adu(tid, pdu)


def report_server_id(tid: int) -> tuple[bytes, bytes]:
    return adu(tid, b"\x11"), adu(tid, b"\x11\x03LAB")


def modbus_session(w: PcapWriter, src: str, dst: str, sport: int, transactions) -> None:
    s = Session(w, src, dst, sport, 502)
    s.handshake()
    for request, response in transactions:
        s.request(request)
        s.response(response)
    s.teardown()


def build(path: str) -> list[tuple[int, str]]:
    w = PcapWriter(path, time.time() - 3600)
    truth: list[tuple[int, str]] = []

    # Normal polling first, so the capture is not all malicious.
    modbus_session(w, "10.10.1.20", PLC, 48000, [read_holding(i + 1, 0, 10) for i in range(5)])

    modbus_session(w, "10.10.1.66", PLC, 48100, [write_single(1, 40, 9999)])
    truth.append((1000101, "register written by a host that is not allowed to write"))

    modbus_session(w, "10.10.1.20", PLC, 48200, [write_coils(1, 0, 8, b"\xff")])
    truth.append((1000101, "operator screen writes outputs (read-only role)"))

    modbus_session(w, "10.10.1.66", PLC, 48300, [diagnostic(1, 4)])
    truth.append((1000102, "controller told to stop answering (listen-only mode)"))

    modbus_session(w, "10.10.1.66", PLC, 48400, [diagnostic(1, 1)])
    truth.append((1000103, "controller told to restart its communications"))

    modbus_session(w, "10.10.1.66", PLC, 48500, [report_server_id(1)])
    truth.append((1000104, "controller asked to identify itself"))

    modbus_session(w, "203.0.113.80", PLC, 48600, [read_holding(1, 0, 4)])
    truth.append((1000105, "Modbus from outside the network"))

    w.close()
    return truth


def main() -> int:
    p = argparse.ArgumentParser(description="Build a labelled Modbus/TCP capture.")
    p.add_argument("-o", "--output", default="../data/ot.pcap")
    p.add_argument("--truth", default=None)
    args = p.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    truth = build(args.output)
    for sid, desc in truth:
        print(f"  SID {sid}  {desc}")
    if args.truth:
        with open(args.truth, "w", encoding="utf-8") as fh:
            fh.writelines(f"{sid},{desc}\n" for sid, desc in truth)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
