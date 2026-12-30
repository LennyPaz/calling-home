#!/usr/bin/env python3
"""report.py: which programs on this PC call a server on a timer?

Usage:  python report.py               in a terminal opened as administrator
        python report.py --check       only says how much there is so far
        python report.py --xml FILE    reads events that were saved with "wevtutil qe ... /f:xml"

It reads what Microsoft's Sysmon wrote down (see sysmon.xml), gives every program and server points with
../beacons.py, and writes my-week/report.html. Nothing leaves this PC. Only the Python standard library is used.
"""
import argparse
import calendar
import codecs
import csv
import html
import json
import os
import re
import subprocess
import sys
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import beacons                                                                        # noqa: E402

LOG = "Microsoft-Windows-Sysmon/Operational"
QUERY = "*[System[(EventID=1 or EventID=3 or EventID=22)]]"
WEEK = os.path.join(HERE, "my-week")
DATA = re.compile(r"<Data Name=(?:'|\")(\w+)(?:'|\")\s*(?:/>|>(.*?)</Data>)", re.S)
EVENT_ID = re.compile(r"<EventID[^>]*>(\d+)</EventID>")
SCRIPT = re.compile(r"[^\\/\"\s]+\.(?:pyw?|ps1|js|jse|vbs|vbe|wsf|hta|jar|dll|cpl)\b", re.I)
SAFE = re.compile(r"[a-z]:\\(?:program files(?: \(x86\))?|windows)\\(?!temp\\)", re.I)      # only an administrator can write there


# ---------------------------------------------------------------- reading

def read_events(chunks):
    """Cut the text that wevtutil prints into events: a dictionary each, with the number of the event as "id"."""
    rest = ""
    for chunk in chunks:
        *events, rest = (rest + chunk).split("</Event>")
        for event in events:
            number = EVENT_ID.search(event)
            if number:
                fields = {name: html.unescape(value).strip() for name, value in DATA.findall(event)}
                # Newer versions of Sysmon write "-" where they know nothing.
                yield dict({name: "" if value == "-" else value for name, value in fields.items()}, id=int(number.group(1)))


def sysmon_log():
    """Sysmon's log as text, in pieces."""
    job = subprocess.Popen(["wevtutil", "qe", LOG, f"/q:{QUERY}", "/f:xml", "/uni:true"],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    decoder = codecs.getincrementaldecoder("utf-16-le")(errors="replace")
    for piece in iter(lambda: job.stdout.read(1 << 20), b""):
        yield decoder.decode(piece)
    problem = job.stderr.read().decode(errors="replace").strip()
    if job.wait():
        sys.exit("report.py: Windows wouldn't give me Sysmon's log. Did you run start.ps1, and is this terminal "
                 f"open as administrator?\n{problem}")


def to_seconds(value, days={}):
    """'2026-12-30 01:02:03.456' (UTC) as seconds. There are many events, so every day is worked out only once."""
    day, clock = value.split(" ")
    if day not in days:
        days[day] = calendar.timegm(datetime.strptime(day, "%Y-%m-%d").timetuple())
    hours, minutes, seconds = clock.split(":")
    return days[day] + int(hours) * 3600 + int(minutes) * 60 + float(seconds)


def addresses(results):
    """The addresses in a DNS answer: 'type:  5 www.example.net;::ffff:192.0.2.7;2001:db8::7;'."""
    for part in results.split(";"):
        part = part.strip()
        if part and not part.startswith("type:"):
            yield plain(part)


def plain(address):
    """IPv4 addresses are often written like IPv6 ones."""
    return address[7:] if address.lower().startswith("::ffff:") and "." in address else address.lower()


# ---------------------------------------------------------------- names

def runs(image, command):
    """What a program that runs other things is running: a Windows service, or a script."""
    if image.lower().endswith("\\svchost.exe"):
        service = re.search(r"\s-s\s+(\S+)", command)
        return service.group(1) if service else ""
    own = os.path.basename(image.replace("\\", "/")).lower()
    names = [name for name in SCRIPT.findall(command) if name.lower() != own]
    return names[0] if names else ""


def program_names(images):
    """The file's name, and the folder too if two programs have the same name. An update often moves a program
    into a folder with a new number, so numbers like 1.0.92 become a star. That's still the same program."""
    folders = defaultdict(set)
    for image in images:
        folder, _, name = image.rpartition("\\")
        folders[name.lower()].add(re.sub(r"\d+(?:\.\d+)+", "*", folder).lower())
    names = {}
    for image in images:
        folder, _, name = image.rpartition("\\")
        folder = re.sub(r"\d+(?:\.\d+)+", "*", folder)
        names[image] = f"{name} in {folder}" if len(folders[name.lower()]) > 1 else name
    return names


def read_week(events, local=False):
    """Every connection as (time, program, server, port), and what is known about the programs and servers."""
    first, asked, started, calls = defaultdict(list), defaultdict(list), {}, []
    for e in events:
        try:
            if e["id"] == 22:
                for n, address in enumerate(addresses(e["QueryResults"])):
                    question = (to_seconds(e["UtcTime"]), e["QueryName"].lower().rstrip("."))
                    asked[(e["ProcessGuid"], address)].append(question)
                    if n == 0:
                        first[(e["ProcessGuid"], address)].append(question)
            elif e["id"] == 1:
                started[e["ProcessGuid"]] = runs(e["Image"], e["CommandLine"])
            elif e["id"] == 3 and e["Initiated"].lower() == "true":
                address = plain(e["DestinationIp"])
                if local or not beacons.is_local(address):
                    number = int(e["DestinationPort"])
                    # A server can use one port for TCP and for UDP. They get a timer each.
                    port = f"{number} (UDP)" if e.get("Protocol", "").lower() == "udp" else number
                    calls.append((to_seconds(e["UtcTime"]), e["Image"], e["ProcessGuid"], address, port,
                                  beacons.KNOWN_PORTS.get(number, ""), e.get("DestinationHostname", "").lower(), e.get("User", "")))
        except (KeyError, ValueError):
            continue                                        # half an event, for example the last one
    for names in (*asked.values(), *first.values()):
        names.sort()
    calls.sort(key=lambda c: c[0])
    programs = program_names({image for _, image, *_ in calls})
    week = []
    for when, image, guid, address, port, note, host, user in calls:
        # Windows remembers an answer for some minutes, so not every call has a question of its own. And two names can lead
        # to the same address. A program takes the first address of an answer, so such a name goes before any other.
        # Without a name, take the one that belongs to the address, or just the address.
        name = last_asked(first.get((guid, address)), when) or last_asked(asked.get((guid, address)), when)
        what = started.get(guid, "")
        week.append({"time": when, "program": programs[image] + (f" ({what})" if what else ""),
                     "server": name or host or address, "port": port, "note": note,
                     "address": address, "file": image, "user": user, "asked": bool(name)})
    return week


def last_asked(names, when):
    """The name a program asked for last before that moment. The clocks of two events can differ a little, so if there
    is none before, one from the second after counts."""
    names = names or []
    at = bisect_right(names, (when, "\uffff")) or bisect_right(names[:1], (when + 1, "\uffff"))
    return names[at - 1][1] if at else ""


def read_planted(since=0, path=None):
    """What plant.py called since the log begins: {server: [(time, every, jitter)]}."""
    planted = defaultdict(list)
    try:
        with open(path or os.path.join(WEEK, "planted.csv"), encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                if float(row["time"]) >= since:
                    planted[row["server"].lower()].append((float(row["time"]), float(row["every"]), float(row["jitter"])))
    except (OSError, KeyError, ValueError):
        pass
    return planted


# ---------------------------------------------------------------- signatures

ASK = """[Console]::OutputEncoding = [Text.Encoding]::UTF8
(ConvertFrom-Json $env:CALLING_HOME_FILES) | ForEach-Object {
  $s = Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue
  $h = Get-FileHash -LiteralPath $_ -Algorithm SHA256 -ErrorAction SilentlyContinue
  [pscustomobject]@{ file = $_; status = [string]$s.Status; by = [string]$s.SignerCertificate.Subject; hash = [string]$h.Hash }
} | ConvertTo-Json -Compress"""


def signatures(files):
    """Who signed each program, and its fingerprint. Only Windows can tell."""
    if os.name != "nt" or not files:
        return {}
    found = {}
    for n in range(0, len(files), 50):                      # an environment variable can't be endless
        env = dict(os.environ, CALLING_HOME_FILES=json.dumps(files[n:n + 50]))
        job = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ASK], env=env, capture_output=True)
        try:
            answer = json.loads(job.stdout.decode("utf-8-sig", errors="replace"))
        except ValueError:
            continue
        for one in answer if isinstance(answer, list) else [answer]:
            name = re.search(r'CN=(?:"((?:[^"]|"")*)"|([^,]*))', one["by"])
            found[one["file"]] = {"status": one["status"], "by": (name.group(1) or name.group(2)).strip() if name else "",
                                  "hash": one["hash"].lower()}
    return found


def group(file, signature):
    """What to look at first: 0 no valid signature, or the file is gone, 1 a folder that needs no administrator, 2 the rest."""
    if signature.get("status") not in (None, "Valid"):
        return 0
    return 2 if SAFE.match(file) else 1


# ---------------------------------------------------------------- the report

def build(week, planted, signed=signatures):
    """Everything the page shows."""
    # Many programs open several connections at once. One that comes less than a second after the last is the same call.
    by, before = defaultdict(list), {}
    for c in week:
        key = (c["program"], c["server"], c["port"])
        if c["time"] - before.get(key, 0) >= 1:
            by[key].append(c)
        before[key] = c["time"]
    rows = [(c["time"], *key, None) for key, calls in by.items() for c in calls]
    notes = {(c["server"], c["port"]): c["note"] for c in week if c["note"]}
    results = beacons.find_beacons(rows, include_local=True, known=notes, caller="program")
    alarms = [r for r in results if r["alert"]]
    files = {key: max(calls, key=lambda c: c["time"])["file"] for key, calls in by.items()}
    known = signed(sorted({files[(r["computer"], r["destination"], r["port"])] for r in alarms}))
    first, last = min(c["time"] for c in week), max(c["time"] for c in week)

    def card(r):
        key = (r["computer"], r["destination"], r["port"])
        calls, file = by[key], files[key]
        every = r["every_seconds"]
        # A stretch with about 24 rounds in it, from the middle of the week, to see the rhythm.
        times = [c["time"] for c in calls]
        middle = times[len(times) // 2] - 12 * every
        start = max(times[0], min(middle, times[-1] - 24 * every)) - every / 2
        return {"program": key[0], "server": key[1], "port": key[2], "points": r["score"], "calls": len(calls),
                "every": beacons.say_time(every), "rounds": r["cycle"], "why": r["why"], "note": r["known"],
                "programs": r["computers"], "file": file, "user": calls[-1]["user"],
                "signature": known.get(file, {}), "group": group(file, known.get(file, {})),
                "addresses": sorted({c["address"] for c in calls})[:4], "named": calls[-1]["asked"],
                "first": times[0], "last": times[-1], "stretch": round(25 * every),
                "strokes": [round((t - start) / (25 * every), 4) for t in times if start <= t <= start + 25 * every][:200],
                "planted": is_planted(key)}

    def is_planted(key):
        return key[1] in planted and "plant.py" in key[0]

    cards = sorted(map(card, alarms), key=lambda c: (c["group"], c["programs"], -c["points"]))
    test = []
    for server, calls in sorted(planted.items(), key=lambda one: one[1][0][1]):
        place = next((n for n, c in enumerate(cards, 1) if c["planted"] and c["server"] == server), 0)
        test.append({"server": server, "every": beacons.say_time(calls[0][1]), "jitter": round(calls[0][2] * 100),
                     "calls": len(calls), "seen": sum(c["server"] == server and "plant.py" in c["program"] for c in week),
                     "points": max((r["score"] for r in results if is_planted((r["computer"], r["destination"])) and
                                    r["destination"] == server), default=0), "place": place})
    return {"from": first, "to": last, "connections": len(week), "programs": len({c["program"] for c in week}),
            "servers": len({c["server"] for c in week}), "cards": cards, "planted": test}


def write_page(report, path):
    with open(os.path.join(HERE, "page.html"), encoding="utf-8") as f:
        page = f.read()
    data = json.dumps(report, ensure_ascii=False).replace("<", "\\u003c")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(page.replace("null/*the report*/", data, 1))


def say(report):
    days = (report["to"] - report["from"]) / 86400
    since = datetime.fromtimestamp(report["from"]).strftime("%A, %B %d, %I:%M %p").replace(" 0", " ")
    print(f"Since {since} ({days:.1f} days): {report['connections']:,} connections from {report['programs']} programs"
          f" to {report['servers']:,} servers. {len(report['cards'])} on a timer so far.")


def main():
    parser = argparse.ArgumentParser(description="List the programs on this PC that call a server on a timer.")
    parser.add_argument("--check", action="store_true", help="only say how much there is so far")
    parser.add_argument("--local", action="store_true", help="include addresses that aren't on the internet")
    parser.add_argument("--xml", metavar="FILE", help="read saved events instead of this PC's log")
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    if args.xml:
        with open(args.xml, "rb") as f:
            wide = f.read(2) in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)      # what > writes in Windows PowerShell
        with open(args.xml, encoding="utf-16" if wide else "utf-8-sig", errors="replace") as f:
            week = read_week(read_events(iter(lambda: f.read(1 << 20), "")), args.local)
    elif os.name == "nt":
        print("Reading Sysmon's log. After a week this can take a few minutes.", flush=True)
        week = read_week(read_events(sysmon_log()), args.local)
    else:
        sys.exit("report.py: this reads the log of a Windows PC. For a network's log, use ../beacons.py.")
    if not week:
        sys.exit("report.py: no connections yet. Give it a few minutes, then try again.")
    report = build(week, read_planted(since=week[0]["time"] - 60), signatures if not args.check else lambda files: {})
    say(report)
    for p in report["planted"]:
        print(f"Planted: {p['server']} called {p['calls']} times, and Sysmon saw {p['seen']} of them.")
    if args.check:
        return
    path = os.path.join(WEEK, "report.html")
    write_page(report, path)
    print(f"Open {path}")


if __name__ == "__main__":
    main()
