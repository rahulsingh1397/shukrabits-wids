#!/usr/bin/env python3
"""wids_logger.py - save everything the c6-wids node prints to files on this PC.

Reads the node's serial port and writes, per day (this PC's local date):

  logs/wids-YYYY-MM-DD.log       every line, prefixed with this PC's timestamp
  logs/events-YYYY-MM-DD.jsonl   one JSON object per "WIDS {...}" event line,
                                 with a "host_time" field added
  logs/nfc-YYYY-MM-DD.jsonl      the same for "NFC {...}" card-tap lines

Lines are echoed to the console too, so this replaces `idf.py monitor` (only one
program can hold the port). Opening the port does not reset the board, and if
the USB link drops the logger waits and reconnects. Ctrl-C stops it.

  python tools/wids_logger.py --port COM3 [--baud 115200] [--out logs]

Needs pyserial; the ESP-IDF Python environment already has it.
"""
import argparse
import datetime
import json
import re
import sys
import time
from pathlib import Path

import serial

ANSI = re.compile(r"\x1b\[[0-9;]*m")  # ESP-IDF log colour codes
STREAMS = {"WIDS ": "events", "NFC ": "nfc"}  # line prefix -> JSONL file name


def clean(raw: bytes) -> str:
    """One serial line as text: undecodable bytes replaced, colours and EOL removed."""
    return ANSI.sub("", raw.decode("utf-8", "replace")).rstrip("\r\n")


def handle_line(line: str, now: datetime.datetime, out: Path):
    """Append one node line to today's files. Returns the JSON record if it was one."""
    day = now.strftime("%Y-%m-%d")
    stamp = now.isoformat(timespec="milliseconds")
    with open(out / f"wids-{day}.log", "a", encoding="utf-8") as f:
        f.write(f"{stamp} {line}\n")
    for prefix, name in STREAMS.items():
        if line.startswith(prefix + "{"):
            break
    else:
        return None
    try:
        ev = json.loads(line[len(prefix):])
    except json.JSONDecodeError:
        return None  # a torn line (e.g. caught mid-line at connect) stays in the .log only
    ev["host_time"] = stamp
    with open(out / f"{name}-{day}.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(ev) + "\n")
    return ev


def run(port: str, baud: int, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    while True:
        ser = serial.Serial()
        ser.port, ser.baudrate, ser.timeout = port, baud, 1
        ser.dtr = False  # both lines released: the board's auto-reset
        ser.rts = False  # circuit leaves the chip running
        try:
            ser.open()
        except serial.SerialException as e:
            print(f"[logger] cannot open {port} ({e}); retrying in 3 s", file=sys.stderr)
            time.sleep(3)
            continue
        print(f"[logger] reading {port} at {baud}, writing to {out.resolve()}", file=sys.stderr)
        pending = b""
        try:
            with ser:
                while True:
                    pending += ser.readline()  # returns early on timeout with a partial line
                    if not pending.endswith(b"\n"):
                        continue
                    line = clean(pending)
                    pending = b""
                    if line:
                        print(line, flush=True)
                        handle_line(line, datetime.datetime.now().astimezone(), out)
        except serial.SerialException as e:
            print(f"[logger] lost {port} ({e}); reconnecting", file=sys.stderr)
            time.sleep(2)


def main() -> None:
    ap = argparse.ArgumentParser(description="Log c6-wids serial output to files.")
    ap.add_argument("--port", required=True, help="serial port, e.g. COM3 or /dev/ttyUSB0")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--out", type=Path, default=Path("logs"), help="output folder (default: logs)")
    args = ap.parse_args()
    sys.stdout.reconfigure(errors="replace")  # raw SSIDs may not fit the console's code page
    try:
        run(args.port, args.baud, args.out)
    except KeyboardInterrupt:
        print("[logger] stopped", file=sys.stderr)


if __name__ == "__main__":
    main()
