#!/usr/bin/env python3
"""beacons.py: list computers that call the same address on a timer.

Usage:  python3 beacons.py conn.log [--all] [--local] [--inside NETWORK] [--known FILE] [--json]

Reads a Zeek conn.log (tab separated or JSON lines) or a CSV with the columns
time, source, destination, port and bytes. Both can be packed as .gz.
Only the Python standard library is used.
"""
import argparse
import csv
import gzip
import ipaddress
import json
import math
import os
import sys
import textwrap
import zlib
from collections import defaultdict
from datetime import datetime
from statistics import median

# I picked these numbers with 8 recordings and then tested them on others. MIN_SHARE came later (see README.md).
MIN_CONNECTIONS = 10   # fewer than this and a pattern can be luck
MIN_SECONDS = 120      # shorter than this is only a burst
CLOSE = 0.15           # a gap "fits" if it is within 15% of a whole multiple of the usual gap
ALERT_SCORE = 75       # an alert needs this score or more
MIN_SHARE = 0.10       # and a timer that covers this much of the log, or still runs when the log ends
MAX_CYCLE = 6          # longest repeating pattern of gaps I test
REPEATS = 0.1          # gaps repeat if they change by under 10% of the usual gap
W_EVEN, W_FIT, W_SIZE, W_LONG = 0.35, 0.35, 0.15, 0.15   # weights of the four parts

# Services that run on a timer by design. A match is only a hint:
# malware can use these ports too, so known rows are still shown.
KNOWN_PORTS = {53: "DNS", 67: "DHCP", 68: "DHCP", 123: "NTP (clock sync)",
               137: "NetBIOS", 138: "NetBIOS", 1900: "SSDP", 5353: "mDNS", 5355: "LLMNR"}

# The columns of a CSV, and what Zeek calls the same things.
CSV_COLUMNS = {"time": "ts", "source": "id.orig_h", "destination": "id.resp_h",
               "port": "id.resp_p", "bytes": "orig_bytes"}


# ---------------------------------------------------------------- reading

def to_seconds(value):
    """Zeek writes 1521911720.6, JSON logs often write 2018-03-24T17:15:20.600000Z."""
    try:
        return float(value)
    except ValueError:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()


def read_line(line, places):
    """One line of the log as (time, source, destination, port, bytes sent).
    The bytes are None if the log doesn't say. A broken line raises an error."""
    if line.lstrip().startswith("{"):                     # Zeek JSON, one object per line
        r = json.loads(line)
        r.setdefault("orig_bytes", None)
    else:                                                 # Zeek tab separated, or CSV
        cells = line.split("\t") if "\t" in line else next(csv.reader([line]))
        r = {name: cells[place] for name, place in places.items() if place < len(cells)}
    when = to_seconds(r["ts"])
    source, destination = r["id.orig_h"].strip(), r["id.resp_h"].strip()
    port = int(str(r["id.resp_p"]))
    size = r.get("orig_bytes", "")
    if size is None or size == "-":
        size = 0             # Zeek gives no size, mostly for calls of one packet. I count 0 bytes.
    elif size == "":
        size = None          # the log doesn't say
    else:
        size = int(str(size))
    if not math.isfinite(when) or not 0 <= port <= 65535 or (size or 0) < 0 \
            or source in ("", "-") or destination in ("", "-"):
        raise ValueError("a value that can't be right")
    return when, source, destination, port, size


def find_places(names):
    """Where the five columns are, by their Zeek names."""
    return {name: names.index(name) for name in CSV_COLUMNS.values() if name in names}


def read_log(path):
    """Return the connections in the log, and how many lines were too broken to read."""
    rows, broken = [], 0
    places = find_places(list(CSV_COLUMNS.values()))       # until a header says otherwise
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8-sig", errors="replace", newline="") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line.startswith("#fields"):                 # the header of a Zeek log
                places = find_places(line.split("\t")[1:])
            if not line.strip() or line.startswith("#"):
                continue
            if not rows and not broken and line.lstrip()[0] != "{" and "\t" not in line:
                names = [name.strip().lower() for name in next(csv.reader([line]))]
                if set(names) & set(CSV_COLUMNS):          # the header of a CSV, in any order
                    if not {"time", "source", "destination", "port"} <= set(names):
                        raise ValueError(f"{path}: the header needs time, source, destination and port")
                    places = find_places([CSV_COLUMNS.get(name, name) for name in names])
                    continue
            try:
                rows.append(read_line(line, places))
            except (AttributeError, KeyError, TypeError, ValueError, OverflowError,
                    RecursionError, csv.Error):
                broken += 1        # for example the last line of a log that is still being written
    return rows, broken


def read_known(path):
    """One entry per line: destination[,port][,note]. Lines that start with # are comments."""
    known = {}
    with open(path, encoding="utf-8-sig") as f:
        for number, line in enumerate(f, 1):
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            destination, port, note = ([p.strip() for p in line.split(",", 2)] + ["", ""])[:3]
            if not destination:
                raise ValueError(f"{path}, line {number}: the address is missing")
            if port and not (port.isdecimal() and int(port) <= 65535):
                raise ValueError(f"{path}, line {number}: {port!r} isn't a port")
            known[(destination, int(port) if port else None)] = note or "my list"
    return known


# ---------------------------------------------------------------- scoring

def spread(values):
    """Return the median and the median distance from it (MAD).
    One missed or late connection hardly moves either of them."""
    middle = median(values)
    return middle, median(abs(v - middle) for v in values)


def is_local(address):
    """True for private, link-local, loopback, multicast and broadcast addresses."""
    try:
        ip = ipaddress.ip_address(address)
        return not ip.is_global or ip.is_multicast
    except ValueError:
        return False


def is_inside(address, networks):
    """True for an address of the own network: a local one, or one in the networks named with --inside."""
    if is_local(address):
        return True
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip in network for network in networks)


def evenness(times, k):
    """Look at the step from each connection to the k-th one after it.
    Returns (evenness from 0 to 1, the usual step in seconds, all steps)."""
    steps = [later - sooner for sooner, later in zip(times, times[k:])]
    usual, off = spread(steps)
    return (max(0.0, 1 - off / usual) if usual > 0 else 0.0), usual, steps


def score_group(times, sizes, log_seconds):
    """Score the calls of one computer to one server and port. Returns a dict or None."""
    times = sorted(times)
    if len(times) < MIN_CONNECTIONS:
        return None
    # 1. Evenness of the gaps: 1.0 when the typical gap is exactly the usual gap.
    cycle = 1
    even, usual, steps = evenness(times, 1)
    # A call nobody answers is several lines in a Zeek log: TCP knocks again after
    # 7, 15 and 31 s, and Zeek has given up after 5. So the gaps repeat in rounds
    # like 7, 9, 17, 48, 7, 9, 17, 48 seconds. One gap at a time looks uneven, but
    # every 4th connection is about 80 s apart. So I look for the shortest round
    # of k connections after which the gaps repeat: a gap and the gap k places
    # later differ by almost nothing. A plain timer repeats at k = 1.
    # I measure in rounds only if that gives a steadier picture than single gaps.
    gaps = [later - sooner for sooner, later in zip(times, times[1:])]
    for k in range(1, MAX_CYCLE + 1):
        if len(times) < MIN_CONNECTIONS * k:
            break                                   # not enough full rounds to judge
        change = median(abs(later - sooner) for sooner, later in zip(gaps, gaps[k:]))
        if change <= REPEATS * median(gaps):
            in_rounds = evenness(times, k)
            if in_rounds[0] > even:
                cycle, (even, usual, steps) = k, in_rounds
            # The shortest round wins, even if a longer one would be steadier.
            # That can miss a pattern like 10, 10, 10, 20, 20, 20 seconds.
            break
    seconds = times[-1] - times[0]
    if usual <= 0 or seconds < MIN_SECONDS:
        return None                                 # a burst: all at once, or over in a moment

    # 2. Fit: share of steps close to 1x, 2x, 3x ... the usual step.
    #    A missed check-in makes a step of 2x, so it still fits.
    close_enough = CLOSE * usual * 1.000001         # a hair more, because computers round times

    def fits(step):
        multiple = round(step / usual)
        return multiple >= 1 and abs(step - multiple * usual) <= close_enough
    fit = sum(fits(s) for s in steps) / len(steps)

    # 3. Size: 1.0 when the typical connection sends the usual number of bytes, also when
    #    that is none. If the log doesn't say how many, the other three parts share its points.
    if None in sizes:
        same_size = None
    else:
        usual_size, size_off = spread(sizes)
        same_size = max(0.0, 1 - size_off / usual_size) if usual_size else float(size_off == 0)

    # 4. Duration: how much of the whole log the group covers.
    lasting = min(1.0, seconds / log_seconds) if log_seconds else 0.0

    score = 100 * (W_EVEN * even + W_FIT * fit + W_SIZE * (same_size or 0) + W_LONG * lasting)
    if same_size is None:
        score /= 1 - W_SIZE
    return {"connections": len(times), "cycle": cycle, "every_seconds": round(usual, 3),
            "lasts_seconds": round(seconds), "score": round(score), "evenness": round(even, 2),
            "fit": round(fit, 2), "same_size": None if same_size is None else round(same_size, 2),
            "lasting": round(lasting, 2), "sizes": say_sizes(sizes, same_size)}


def find_beacons(rows, include_local=False, known=None, caller="computer", inside=()):
    """Group the rows by (computer, destination, port) and score every group.
    caller: what the sources in the log are. On one Windows PC they are programs.
    inside: the own networks, if they have public addresses. Then only calls from them count."""
    known = known or {}
    groups = defaultdict(lambda: ([], []))
    callers = defaultdict(set)              # destination -> computers that talk to it
    for when, source, destination, port, size in rows:
        times, sizes = groups[(source, destination, port)]
        times.append(when)
        sizes.append(size)
        callers[destination].add(source)
    all_times = [r[0] for r in rows]
    log_end = max(all_times, default=0)
    log_seconds = log_end - min(all_times, default=0)
    results = []
    for (source, destination, port), (times, sizes) in groups.items():
        if len(times) < MIN_CONNECTIONS:
            continue
        if is_inside(destination, inside) and not include_local:
            continue
        if inside and not is_inside(source, inside):
            continue                                # a call from outside
        result = score_group(times, sizes, log_seconds)
        if result is None:
            continue
        # A burst can be as even as a timer. Malware's timer goes on. So it has to cover
        # a tenth of the log, or still run when the log ends: then it may have just begun.
        still_runs = log_end - max(times) <= 2 * result["every_seconds"]
        goes_on = still_runs or max(times) - min(times) >= MIN_SHARE * log_seconds
        note = known.get((destination, port)) or known.get((destination, None)) \
            or KNOWN_PORTS.get(port, "")
        result.update(computer=source, destination=destination, port=port, known=note,
                      computers=len(callers[destination]), goes_on=goes_on,
                      alert=result["score"] >= ALERT_SCORE and goes_on)
        result["why"] = why(result, caller)
        results.append(result)
    # Rare destinations first: an address only one computer calls is more
    # interesting than one that every computer calls. Then best score first.
    return sorted(results, key=lambda r: (r["computers"], -r["score"]))


# ---------------------------------------------------------------- writing

def say_time(seconds):
    """610 -> '10 min 10 s'."""
    if seconds < 10:
        return f"{seconds:.2g} s"
    hours, rest = divmod(int(round(seconds)), 3600)
    minutes, secs = divmod(rest, 60)
    parts = [f"{hours} h" * bool(hours), f"{minutes} min" * bool(minutes), f"{secs} s" * bool(secs)]
    return " ".join(p for p in parts if p)


def say_sizes(sizes, same_size):
    if same_size is None:
        return "sizes not in the log"
    if not any(sizes):
        return "no data measured"
    if len(set(sizes)) == 1:
        return "same size each time"
    return "similar sizes" if same_size >= 0.9 else "sizes vary"


def why(r, caller="computer"):
    """Say in plain words where the score comes from."""
    what = "gap" if r["cycle"] == 1 else "round"
    calls = f"{r['connections']} connections" + (f" in rounds of {r['cycle']}" if r["cycle"] > 1 else "")
    who = f"Only this {caller} calls it." if r["computers"] == 1 else f"{r['computers']} {caller}s call it."
    known = f" Known: {r['known']}." if r["known"] else ""
    if r["score"] >= ALERT_SCORE and not r["goes_on"]:
        known += " No alert, because it stopped long before the log ends."
    return (f"{calls}, usual {what} {say_time(r['every_seconds'])} ({r['fit']:.0%} of the {what}s fit). "
            f"{r['sizes'].capitalize()}. Seen for {say_time(r['lasts_seconds'])}. {who}{known}")


def print_list(title, results):
    print(f"\n{title} ({len(results)})")
    for r in results:
        print(f"{r['score']:>5}  {r['computer']} calls {r['destination']}, port {r['port']}")
        print(textwrap.fill(r["why"], 78, initial_indent=" " * 7, subsequent_indent=" " * 7))


def main(argv=None):
    parser = argparse.ArgumentParser(description="List computers that call the same address on a timer.")
    parser.add_argument("log", help="a Zeek conn.log (tab separated or JSON) or a CSV, also as .gz")
    parser.add_argument("--all", action="store_true", help="also list what isn't an alert")
    parser.add_argument("--local", action="store_true", help="include addresses that aren't on the internet")
    parser.add_argument("--inside", metavar="NETWORK", action="append", default=[],
                        help="your own network, if it has public addresses, like 198.51.100.0/24")
    parser.add_argument("--known", metavar="FILE", help="addresses you know: destination,port,note")
    parser.add_argument("--json", action="store_true", help="print JSON instead")
    args = parser.parse_args(argv)
    inside = []
    for network in args.inside:
        try:
            inside.append(ipaddress.ip_network(network, strict=False))
        except ValueError:
            sys.exit(f"beacons.py: {network!r} isn't a network. Write it like 198.51.100.0/24.")
    try:
        rows, broken = read_log(args.log)
        known = read_known(args.known) if args.known is not None else None
    except OSError as problem:
        name = args.log if problem.filename is None else problem.filename
        sys.exit(f"beacons.py: can't read {name!r}: {problem.strerror or problem}")
    except (EOFError, zlib.error) as problem:
        sys.exit(f"beacons.py: can't read {args.log!r}: {problem}")
    except (ValueError, csv.Error) as problem:
        sys.exit(f"beacons.py: {problem}")
    if broken and not rows:
        sys.exit("beacons.py: couldn't read a single line. It needs a Zeek conn.log, or a CSV"
                 " with time,source,destination,port,bytes.")
    if broken:
        print(f"beacons.py: left out {broken} broken line{'s' * (broken > 1)}.", file=sys.stderr)
    results = find_beacons(rows, args.local, known, inside=inside)
    alerts = [r for r in results if r["alert"]]
    if args.json:
        json.dump(results if args.all else alerts, sys.stdout, indent=1)
        print()
        return
    print_list("On a timer", [r for r in alerts if not r["known"]])
    print_list("On a timer, but a known port or server", [r for r in alerts if r["known"]])
    if args.all:
        print_list("No alert", [r for r in results if not r["alert"]])


if __name__ == "__main__":
    try:
        main()
        sys.stdout.flush()
    except BrokenPipeError:                                # for example: beacons.py conn.log | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
