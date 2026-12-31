#!/usr/bin/env python3
"""Tests for beacons.py. Run:  python3 -m unittest  (in this folder)."""
import contextlib
import gzip
import io
import json
import os
import random
import tempfile
import unittest

import beacons


def rows_from_gaps(gaps, source="10.0.0.5", destination="1.2.3.4", port=443, size=200, start=1000.0):
    """Build log rows from a list of gaps in seconds."""
    times = [start]
    for gap in gaps:
        times.append(times[-1] + gap)
    return [(t, source, destination, port, size) for t in times]


def pad(rows, seconds):
    """Add one unrelated connection so the log is `seconds` long."""
    first = min(r[0] for r in rows)
    return rows + [(first + seconds, "10.0.0.99", "5.6.7.9", 80, 1)]


class Scoring(unittest.TestCase):
    def test_worked_example(self):
        # 11 connections, one check-in missed (the gap of 120), log is one hour long.
        gaps = [60, 61, 59, 60, 120, 60, 62, 60, 58, 60]
        result = beacons.find_beacons(pad(rows_from_gaps(gaps), 3600))[0]
        self.assertEqual(result["every_seconds"], 60)
        self.assertEqual(result["evenness"], 0.99)       # 1 - 0.5 / 60
        self.assertEqual(result["fit"], 1.0)             # the gap of 120 is 2 x 60
        self.assertEqual(result["same_size"], 1.0)
        self.assertEqual(result["lasting"], 0.18)        # 660 s of 3600 s
        self.assertEqual(result["score"], 87)
        self.assertTrue(result["alert"])

    def test_steady_timer_is_an_alert(self):
        result = beacons.find_beacons(rows_from_gaps([300] * 50))[0]
        self.assertEqual(result["score"], 100)

    def test_random_traffic_is_not_an_alert(self):
        rng = random.Random(1)
        for _ in range(50):
            gaps = [rng.expovariate(1 / 300) for _ in range(100)]
            sizes_vary = [(r[0], r[1], r[2], r[3], rng.randint(100, 5000)) for r in rows_from_gaps(gaps)]
            self.assertFalse(beacons.find_beacons(sizes_vary)[0]["alert"])

    def test_jitter_and_missed_check_ins_still_alert(self):
        rng = random.Random(2)
        gaps = []
        for _ in range(200):
            gap = 60 * rng.uniform(0.8, 1.2)             # 20% jitter
            while rng.random() < 0.2:                    # 20% of check-ins missed
                gap += 60 * rng.uniform(0.8, 1.2)
            gaps.append(gap)
        self.assertTrue(beacons.find_beacons(rows_from_gaps(gaps))[0]["alert"])

    def test_a_burst_is_no_alert_but_a_timer_that_still_runs_is(self):
        burst = rows_from_gaps([30] * 20)                          # ten minutes
        day = 86400
        ended = beacons.find_beacons(pad(burst, day))[0]           # early in a log of a whole day
        self.assertGreaterEqual(ended["score"], beacons.ALERT_SCORE)
        self.assertFalse(ended["alert"])
        self.assertIn("stopped long before the log ends", ended["why"])
        before = [(burst[0][0] - day, "10.0.0.99", "5.6.7.9", 80, 1)]
        running = beacons.find_beacons(before + burst)[0]          # the same ten minutes at its very end
        self.assertEqual(running["score"], ended["score"])
        self.assertTrue(running["alert"])

    def test_a_tenth_of_the_log_is_long_enough(self):
        timer = rows_from_gaps([60] * 144)                         # 8,640 seconds, a tenth of a day
        self.assertTrue(beacons.find_beacons(pad(timer, 86400))[0]["alert"])
        self.assertFalse(beacons.find_beacons(pad(timer, 86500))[0]["alert"])

    def test_very_random_pauses_hide_from_it(self):
        # The limit that the README names: up to 20% always gets an alert, 50% never does.
        rng = random.Random(3)
        for share, alert in ((0.2, True), (0.5, False)):
            for _ in range(20):
                gaps = [60 * rng.uniform(1 - share, 1 + share) for _ in range(1440)]
                self.assertEqual(beacons.find_beacons(rows_from_gaps(gaps))[0]["alert"], alert)

    def test_retry_pattern_is_found_as_a_cycle(self):
        # What the Hakai sample did: 7, 9, 17, 48 seconds, again and again.
        result = beacons.find_beacons(rows_from_gaps([7.2, 8.6, 16.6, 47.7] * 30))[0]
        self.assertEqual(result["cycle"], 4)
        self.assertAlmostEqual(result["every_seconds"], 80.1, places=1)
        self.assertTrue(result["alert"])

    def test_too_early_and_too_late_count_the_same(self):
        def fit(odd_gap):
            return beacons.find_beacons(rows_from_gaps([60] * 20 + [odd_gap]))[0]["fit"]
        self.assertEqual((fit(51), fit(69)), (1.0, 1.0))
        self.assertLess(fit(50), 1.0)
        self.assertLess(fit(70), 1.0)

    def test_a_gap_right_at_the_limit_fits_with_a_real_date_too(self):
        gaps = [61] * 8 + [51.85]            # 51.85 is exactly 15% less than 61
        fits = [beacons.find_beacons(rows_from_gaps(gaps, start=start))[0]["fit"] for start in (0, 1500000000)]
        self.assertEqual(fits, [1.0, 1.0])

    def test_without_sizes_the_other_parts_share_the_points(self):
        result = beacons.find_beacons(rows_from_gaps([60] * 20, size=None))[0]
        self.assertIsNone(result["same_size"])
        self.assertEqual(result["score"], 100)
        half = beacons.find_beacons(pad(rows_from_gaps([60] * 20, size=None), 2400))[0]
        self.assertEqual(half["score"], 91)              # (35 + 35 + 7.5) of 85

    def test_random_traffic_without_sizes_is_not_an_alert(self):
        rng = random.Random(3)
        for _ in range(50):
            gaps = [rng.expovariate(1 / 300) for _ in range(100)]
            self.assertFalse(beacons.find_beacons(rows_from_gaps(gaps, size=None))[0]["alert"])

    def test_too_few_connections_are_ignored(self):
        self.assertEqual(beacons.find_beacons(rows_from_gaps([300] * 8)), [])

    def test_short_burst_is_ignored(self):
        self.assertEqual(beacons.find_beacons(rows_from_gaps([1] * 100)), [])

    def test_local_destinations_need_the_flag(self):
        rows = rows_from_gaps([300] * 20, destination="192.168.1.1")
        self.assertEqual(beacons.find_beacons(rows), [])
        self.assertEqual(len(beacons.find_beacons(rows, include_local=True)), 1)
        multicast = rows_from_gaps([300] * 20, destination="224.0.0.251", port=5353)
        self.assertEqual(beacons.find_beacons(multicast), [])

    def test_known_port_is_marked_but_not_hidden(self):
        result = beacons.find_beacons(rows_from_gaps([64] * 30, port=123))[0]
        self.assertTrue(result["alert"])
        self.assertIn("NTP", result["known"])

    def test_known_server_gets_my_note(self):
        known = {("1.2.3.4", 443): "our update server"}
        result = beacons.find_beacons(rows_from_gaps([300] * 20), known=known)[0]
        self.assertEqual(result["known"], "our update server")

    def test_rare_destination_comes_first(self):
        shared = []
        for n in range(1, 4):
            shared += rows_from_gaps([300] * 20, source=f"10.0.0.{n}", destination="5.6.7.8")
        rare = rows_from_gaps([310] * 20, source="10.0.0.1", destination="1.2.3.4")
        results = beacons.find_beacons(shared + rare)
        self.assertEqual(results[0]["destination"], "1.2.3.4")
        self.assertEqual(results[0]["computers"], 1)
        self.assertEqual(results[1]["computers"], 3)


class Files(unittest.TestCase):
    def write(self, text, suffix):
        f = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name


class Reading(Files):
    def read(self, text, suffix=".csv"):
        return beacons.read_log(self.write(text, suffix))

    def test_zeek_tab_separated(self):
        text = ("#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\torig_bytes\n"
                "1500000000.5\tC1\t10.0.0.5\t50000\t1.2.3.4\t443\ttcp\t200\n"
                "1500000060.5\tC2\t10.0.0.5\t50001\t1.2.3.4\t443\ttcp\t-\n#close\n")
        self.assertEqual(self.read(text, ".log"),
                         ([(1500000000.5, "10.0.0.5", "1.2.3.4", 443, 200),
                           (1500000060.5, "10.0.0.5", "1.2.3.4", 443, 0)], 0))

    def test_zeek_json_lines(self):
        line = {"ts": "2018-03-24T17:15:20.500000Z", "id.orig_h": "10.0.0.5", "id.resp_h": "1.2.3.4", "id.resp_p": 443}
        text = json.dumps(dict(line, orig_bytes=200)) + "\n\t " + json.dumps(line) + "\n"
        self.assertEqual(self.read(text, ".json"),
                         ([(1521911720.5, "10.0.0.5", "1.2.3.4", 443, 200),
                           (1521911720.5, "10.0.0.5", "1.2.3.4", 443, 0)], 0))

    def test_csv_with_and_without_a_header(self):
        row = (1500000000.0, "10.0.0.5", "1.2.3.4", 443, 200)
        for text in ("1500000000,10.0.0.5,1.2.3.4,443,200\n",
                     "time,source,destination,port,bytes\n1500000000,10.0.0.5,1.2.3.4,443,200\n",
                     "Port, Bytes, Destination, Source, Time\n443,200, 1.2.3.4 ,10.0.0.5,1500000000\n",
                     '"time","destination","source","port","bytes"\n1500000000,1.2.3.4,10.0.0.5,443,200\n'):
            self.assertEqual(self.read(text), ([row], 0))
        self.assertEqual(self.read("1500000000,10.0.0.5,1.2.3.4,443\n"), ([row[:4] + (None,)], 0))

    def test_half_a_header_is_a_problem(self):
        with self.assertRaises(ValueError):
            self.read("time,dst,src,port\n1500000000,1.2.3.4,10.0.0.5,443\n")

    def test_broken_lines_are_left_out_and_counted(self):
        good = {"ts": 1500000000, "id.orig_h": "a", "id.resp_h": "b", "id.resp_p": 443, "orig_bytes": 1}
        for bad in (dict(good, ts=None), dict(good, **{"id.resp_h": None}),
                    dict(good, **{"id.orig_h": ["a"]}), dict(good, **{"id.resp_p": True})):
            rows, broken = self.read(json.dumps(good) + "\n" + json.dumps(bad) + '\n{"ts": 15000', ".json")
            self.assertEqual((len(rows), broken), (1, 2))
        for bad in ("60,a", "nan,a,b,443,1", "hello", "60, ,b,443,1", "60,a,-,443,1", "60,a,b,70000,1",
                    "60,a,b,-1,1", "60,a,b,443.9,1", "60,a,b,web,1", "60,a,b,443,-1", "60,a,b,443,0.5"):
            rows, broken = self.read("1,a,b,443,1\n" + bad + "\n")
            self.assertEqual((len(rows), broken), (1, 1), bad)

    def test_known_list(self):
        known = beacons.read_known(self.write(
            "# mine\n1.2.3.4,443,department #7\n1.2.3.5,443,\n\n1.2.3.6\n1.2.3.7,,ours, since May\n", ".txt"))
        self.assertEqual(known, {("1.2.3.4", 443): "department #7", ("1.2.3.5", 443): "my list",
                                 ("1.2.3.6", None): "my list", ("1.2.3.7", None): "ours, since May"})

    def test_a_mistake_in_the_known_list_says_where(self):
        for bad in ("1.2.3.4,https,web server", "1.2.3.4,70000,web server", ",443,web server"):
            with self.assertRaises(ValueError) as stop:
                beacons.read_known(self.write("# mine\n" + bad + "\n", ".txt"))
            self.assertIn("line 2", str(stop.exception))


class Program(Files):
    def run_it(self, *options):
        """Return what the program writes to the screen."""
        shown = io.StringIO()
        with contextlib.redirect_stdout(shown), contextlib.redirect_stderr(io.StringIO()):
            beacons.main(list(options))
        return shown.getvalue()

    def test_the_readme_shows_the_real_output(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        shown = self.run_it(os.path.join(here, "example.csv"))
        self.assertIn("```\n" + shown.strip() + "\n```", readme)

    def test_problems_end_with_one_plain_line(self):
        useless = self.write("hello\n42,a\n", ".csv")
        log = self.write("1,a,b,443,1\n", ".csv")
        damaged = self.write("", ".csv.gz")
        with open(damaged, "wb") as f:
            packed = gzip.compress(b"time,source,destination,port\n" * 50)
            f.write(packed[:10] + packed[11:])
        for options, word in ((["no-such-file.log"], "no-such-file.log"), ([useless], "single line"), ([damaged], ""),
                              ([useless, "--json"], "single line"), ([log, "--known", ""], "can't read ''"),
                              ([log, "--known", self.write("1.2.3.4,x", ".txt")], "line 1"),
                              ([log, "--inside", "1.1.1"], "isn't a network")):
            with self.assertRaises(SystemExit) as stop:
                self.run_it(*options)
            self.assertIn(word, str(stop.exception))

    def test_only_calls_from_inside_to_outside_count(self):
        rows = rows_from_gaps([60] * 30, source="1.1.1.7", destination="8.8.4.4")        # out
        rows += rows_from_gaps([60] * 30, source="1.1.1.7", destination="1.1.1.9")       # inside the network
        rows += rows_from_gaps([60] * 30, source="9.9.9.9", destination="1.1.1.7")       # in
        path = self.write("time,source,destination,port,bytes\n" + "".join(f"{t},{a},{b},{p},{n}\n" for t, a, b, p, n in rows), ".csv")
        def pairs(*options):
            return sorted((r["computer"], r["destination"]) for r in json.loads(self.run_it(path, "--json", *options)))
        self.assertEqual(pairs("--inside", "1.1.1.0/24"), [("1.1.1.7", "8.8.4.4")])
        self.assertEqual(pairs("--inside", "1.1.1.0/24", "--local"), [("1.1.1.7", "1.1.1.9"), ("1.1.1.7", "8.8.4.4")])
        self.assertEqual(len(pairs()), 3)        # without --inside, all of these are addresses on the internet

    def test_an_empty_log_is_not_a_problem(self):
        self.assertEqual(json.loads(self.run_it(self.write("", ".log"), "--json")), [])

    def test_sizes_are_called_the_same_only_if_they_are(self):
        def sentence(sizes):
            return beacons.find_beacons([(n * 60, "a", "1.2.3.4", 443, size) for n, size in enumerate(sizes)])[0]["why"]
        self.assertIn("Same size each time.", sentence([100] * 10))
        self.assertIn("Similar sizes.", sentence([100] * 6 + [200] * 4))
        self.assertIn("Sizes vary.", sentence([100, 300] * 5))
        self.assertIn("No data measured.", sentence([0] * 10))
        self.assertIn("Sizes not in the log.", sentence([None] * 10))

    def test_say_time(self):
        self.assertEqual([beacons.say_time(s) for s in (0.04, 3.998, 602, 3600, 90061)],
                         ["0.04 s", "4 s", "10 min 2 s", "1 h", "25 h 1 min 1 s"])


if __name__ == "__main__":
    unittest.main()
