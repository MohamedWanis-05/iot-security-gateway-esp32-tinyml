#!/usr/bin/env python3
"""Saves the flow records streamed by the ESP32 gateway into a CSV file.

The ESP32 gets its address from your router (DHCP), so use the address it prints
in its serial log ("Ethernet got IP: ...") or look it up in the router's device list.

    python flow_logger.py <ESP32 IP>              -> appends to flows.csv
    python flow_logger.py <ESP32 IP> -o my.csv

Reconnects automatically. The gateway replays its last 64 rows on every
connection, so rows already in the file are skipped.
If the router hands the ESP32 a new address, restart the script with the new one
(or reserve a fixed address for the ESP32's MAC in the router's DHCP settings).
"""
import argparse
import os
import socket
import time

PORT = 5007


def load_existing(path):
    if not os.path.exists(path):
        return set(), False
    with open(path, newline="") as f:
        rows = {line.rstrip("\r\n") for line in f}
    return rows, bool(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host", help="IP address of the ESP32 gateway")
    ap.add_argument("-p", "--port", type=int, default=PORT)
    ap.add_argument("-o", "--output", default="flows.csv")
    args = ap.parse_args()

    seen, has_header = load_existing(args.output)
    out = open(args.output, "a", newline="", buffering=1)
    print("Saving to:", os.path.abspath(args.output))
    saved = 0

    while True:
        try:
            print(f"Connecting to {args.host}:{args.port} ...")
            with socket.create_connection((args.host, args.port), timeout=10) as sock:
                sock.settimeout(15)
                print("Connected. Flows appear after they finish (60 s idle or the active timeout).")
                buf = b""
                while True:
                    try:
                        chunk = sock.recv(4096)
                    except socket.timeout:
                        print(f"Connected, waiting for finished flows... ({saved} saved so far)")
                        continue
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        raw, buf = buf.split(b"\n", 1)
                        line = raw.decode("ascii", "replace").rstrip("\r")
                        if not line:
                            continue
                        if line.startswith("L4_SRC_PORT"):      # header row
                            if not has_header:
                                out.write(line + "\n")
                                has_header = True
                            continue
                        if line in seen:
                            continue
                        seen.add(line)
                        out.write(line + "\n")
                        saved += 1
                        print(line[:100])
        except (OSError, socket.timeout) as e:
            print("Connection problem:", e)
        time.sleep(3)


if __name__ == "__main__":
    main()
