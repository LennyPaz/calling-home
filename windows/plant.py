#!/usr/bin/env python3
"""plant.py: call servers of your own on a timer, the way malware does, to see if report.py finds it.

Usage:  python plant.py SERVER [SERVER] [SERVER]

The first server is called every 5 minutes, the second every 10 minutes and up to 20% earlier or later,
the third every 30 minutes and up to 50% earlier or later. Each call only asks for /robots.txt.
What was called when goes into my-week/planted.csv. Ctrl+C stops it.
"""
import argparse
import csv
import http.client
import os
import random
import time

TIMERS = [(300, 0.0), (600, 0.2), (1800, 0.5)]     # seconds, and how much earlier or later a call may come
HERE = os.path.dirname(os.path.abspath(__file__))
FILE = os.path.join(HERE, "my-week", "planted.csv")


def wait_for(seconds, jitter, rng=random):
    """How long until the next call."""
    return seconds * rng.uniform(1 - jitter, 1 + jitter)


def call(server):
    """One call: connect, ask for one small file, hang up. Returns how it went."""
    connection = None
    try:
        connection = http.client.HTTPSConnection(server, timeout=20)
        connection.request("HEAD", "/robots.txt", headers={"User-Agent": "calling-home plant.py"})
        return str(connection.getresponse().status)
    except (OSError, http.client.HTTPException) as problem:
        return type(problem).__name__
    finally:
        if connection:
            connection.close()


def run(servers, faster=1.0, rounds=None, clock=time, call=call, path=FILE):
    """Call every server on its own timer. rounds: stop after that many calls (for the tests)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    new = not os.path.exists(path)
    with open(path, "a", encoding="utf-8", newline="") as f:
        log = csv.writer(f)
        if new:
            log.writerow(["time", "server", "every", "jitter", "answer"])
        due = [clock.time() + 5 * n for n in range(len(servers))]
        while rounds is None or rounds > 0:
            n = min(range(len(servers)), key=due.__getitem__)
            clock.sleep(max(0.0, due[n] - clock.time()))
            seconds, jitter = TIMERS[n]
            now = clock.time()                       # after a night asleep the clock is far ahead
            log.writerow([f"{now:.3f}", servers[n], seconds / faster, jitter, call(servers[n])])
            f.flush()
            due[n] = now + wait_for(seconds, jitter) / faster
            rounds = rounds - 1 if rounds else rounds


def main():
    parser = argparse.ArgumentParser(description="Call servers of your own on a timer, to test report.py.")
    parser.add_argument("server", nargs="+", help="a server of your own, such as www.example.org")
    parser.add_argument("--faster", type=float, default=1.0, help="60 makes minutes out of hours, for a quick try")
    args = parser.parse_args()
    if len(args.server) > len(TIMERS):
        parser.error("three servers at most")
    try:
        run(args.server, args.faster)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
