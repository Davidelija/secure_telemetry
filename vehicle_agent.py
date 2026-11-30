"""Vehicle agent: the deployable asset.

One run = one trip uploaded:
  1. ECU     replays a candump log onto a CAN bus (python-can "virtual"
             interface, so no sudo or kernel vcan module is needed).
  2. Node    listens on the bus and encrypts every frame it sees (or, with
             --allowlist, only securelog.ALLOWED_IDS) with AES-256-GCM
             (format v2: header, frames, end; VIN + session + index as AAD).
  3. ISO-TP  the node sends each encrypted message to the gateway over ISO-TP
             (can-isotp, tx 0x700 / rx 0x708) on the same bus.
  4. Gateway checks every message reassembled intact, records the exact frames
             seen on the bus, and uploads that record over HTTPS to the ingest
             service with the device token.

Usage:
  python vehicle_agent.py --vin VIN --log logs/log.txt --server https://HOST:4107 --cacert cert.pem
Secrets come from the environment (never the command line):
  VEHICLE_PASSWORD   the VIN's password (asked for if unset)
  DEVICE_TOKEN       the upload token from tools/provision_device.py (asked for if unset)
Options:
  --save FILE        also write the recorded bus frames to FILE
  --allowlist        send only the allowlisted CAN IDs instead of every frame
  --insecure         skip certificate checking (local testing only)
"""
import argparse
import getpass
import os
import sys
import threading

import can
import isotp
import requests

from securelog import (ALLOWED_IDS, CHANNEL, RX_ID, TX_ID, LogError, allowed, check_vin_password,
                       derive_key, read_candump, seal_log)

BUS_CHANNEL = "vehicle-can"
ISOTP_PARAMS = {"stmin": 0, "blocksize": 0, "tx_padding": 0x00, "blocking_send": False}


def _drain(bus, out):
    """Move every ISO-TP frame waiting on the sniffer bus into out as text lines."""
    while (msg := bus.recv(timeout=0)) is not None:
        if msg.arbitration_id in (TX_ID, RX_ID):
            out.append(f"{CHANNEL} {msg.arbitration_id:03X}#{bytes(msg.data).hex().upper()}")


def record_trip(vin, password, candump_text, allowlist=False):
    """Run ECU -> node -> ISO-TP -> gateway on a virtual bus. Returns (wire_text, stats).

    By default every frame on the bus is sent; allowlist=True keeps only ALLOWED_IDS.
    """
    frames = list(read_candump(candump_text))
    buses = [can.Bus(interface="virtual", channel=BUS_CHANNEL) for _ in range(5)]
    ecu, node_rx, node_tx, gateway, sniffer = buses
    tx = isotp.CanStack(node_tx, address=isotp.Address(isotp.AddressingMode.Normal_11bits,
                        txid=TX_ID, rxid=RX_ID), params=ISOTP_PARAMS)
    rx = isotp.CanStack(gateway, address=isotp.Address(isotp.AddressingMode.Normal_11bits,
                        txid=RX_ID, rxid=TX_ID), params=ISOTP_PARAMS)
    tx.start()
    rx.start()
    wire, kept, dropped = [], [], {}
    try:
        # 1 + 2: the ECU puts the trip on the bus; the node keeps every frame (or the allowlist)
        for ts, can_id, ext, data in frames:
            ecu.send(can.Message(arbitration_id=can_id, is_extended_id=ext, data=data, timestamp=ts))
            msg = node_rx.recv(timeout=1)
            if msg is None:
                raise RuntimeError("node did not see a frame on the bus")
            if not allowlist or allowed(msg.arbitration_id):
                kept.append((ts, msg.arbitration_id, msg.is_extended_id, bytes(msg.data)))
            else:
                dropped[msg.arbitration_id] = dropped.get(msg.arbitration_id, 0) + 1
        _drain(sniffer, [])                       # forget the raw ECU traffic

        # 3 + 4: encrypted messages cross the bus over ISO-TP; the gateway checks each
        for blob in seal_log(derive_key(vin, password), vin, kept):
            tx.send(blob)
            got = rx.recv(block=True, timeout=5)
            if got != blob:
                raise RuntimeError("ISO-TP message did not arrive intact at the gateway")
            _drain(sniffer, wire)
        threading.Event().wait(0.05)
        _drain(sniffer, wire)
    finally:
        tx.stop()
        rx.stop()
        for b in buses:
            b.shutdown()
    stats = {"frames_on_bus": len(frames), "kept": len(kept), "dropped": dropped,
             "isotp_frames": len(wire)}
    return "\n".join(wire) + "\n", stats


def upload(server, token, wire_text, verify):
    return requests.post(f"{server.rstrip('/')}/logs", data=wire_text.encode("ascii"),
                         headers={"Authorization": f"Bearer {token}", "Content-Type": "text/plain"},
                         verify=verify, timeout=30)


def main():
    p = argparse.ArgumentParser(description="Record one trip and upload it.")
    p.add_argument("--vin", required=True)
    p.add_argument("--log", required=True, help="plain candump log to replay")
    p.add_argument("--server", required=True, help="ingest URL, e.g. https://host:4107")
    p.add_argument("--cacert", help="server certificate to trust (self-signed)")
    p.add_argument("--insecure", action="store_true", help="do not check the certificate")
    p.add_argument("--save", help="also write the recorded bus frames here")
    p.add_argument("--allowlist", action="store_true", help="send only the allowlisted CAN IDs")
    a = p.parse_args()

    vin = a.vin.upper()
    password = os.environ.get("VEHICLE_PASSWORD") or getpass.getpass("VIN password: ")
    token = os.environ.get("DEVICE_TOKEN") or getpass.getpass("Device token: ")
    if not check_vin_password(vin, password):
        sys.exit("Error: VIN must be 17 characters (no I, O, Q) and the password 12-20 characters.")
    try:
        with open(a.log) as f:
            wire_text, stats = record_trip(vin, password, f.read(), a.allowlist)
    except (OSError, LogError, RuntimeError) as e:
        sys.exit(f"Error: {e}")

    if a.allowlist:
        names = ", ".join(f"{i:08X} x{n}" for i, n in sorted(stats["dropped"].items())) or "none"
        print(f"Bus: {stats['frames_on_bus']} frames. Kept {stats['kept']} "
              f"({', '.join(ALLOWED_IDS.values())}). Dropped: {names}.")
    else:
        print(f"Bus: {stats['frames_on_bus']} frames. Sending all {stats['kept']}.")
    print(f"ISO-TP: {stats['isotp_frames']} frames recorded between node and gateway.")
    if a.save:
        with open(a.save, "w", newline="\n") as f:
            f.write(wire_text)

    verify = False if a.insecure else (a.cacert or True)
    try:
        resp = upload(a.server, token, wire_text, verify)
    except requests.RequestException as e:
        sys.exit(f"Error: could not reach the ingest service ({type(e).__name__}).")
    detail = resp.json().get("stored") or resp.json().get("detail") if resp.headers.get(
        "content-type", "").startswith("application/json") else resp.reason
    print(f"Upload: {resp.status_code} {detail}")
    sys.exit(0 if resp.status_code == 201 else 1)


if __name__ == "__main__":
    main()
