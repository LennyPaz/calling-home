#!/usr/bin/env python3
"""Tests for the Windows part. Run:  python -m unittest discover -s windows  (in the folder above)."""
import csv
import html
import os
import random
import sys
import tempfile
import unittest
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import plant                                                                          # noqa: E402
import report                                                                         # noqa: E402

START = datetime(2026, 12, 30, 1, 0, tzinfo=timezone.utc).timestamp()


def event(number, when, **fields):
    """One event the way wevtutil prints it."""
    utc = datetime.fromtimestamp(when, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    data = "".join(f"<Data Name='{name}'>{html.escape(str(value), quote=False)}</Data>" for name, value in
                   dict({"RuleName": "", "UtcTime": utc}, **fields).items())
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon' "
            f"Guid='{{5770385f-c22a-43e0-bf4c-06f5698ffbd9}}'/><EventID>{number}</EventID><Version>5</Version></System>"
            f"<EventData>{data}</EventData></Event>\r\n")


def connect(when, image, address, port=443, guid="{1}", initiated="true", **more):
    return event(3, when, ProcessGuid=guid, ProcessId=77, Image=image, Initiated=initiated,
                 SourceIp="192.168.1.20", SourcePort=50000, DestinationIp=address, DestinationPort=port,
                 **dict({"Protocol": "tcp", "DestinationHostname": "", "User": "PC\\me"}, **more))


def ask(when, name, results, image="C:\\a.exe", guid="{1}"):
    return event(22, when, ProcessGuid=guid, ProcessId=77, QueryName=name, QueryStatus=0, QueryResults=results, Image=image)


def week(*events, **how):
    return report.read_week(report.read_events(["".join(events)]), **how)


class Reading(unittest.TestCase):
    def test_a_connection(self):
        [c] = week(connect(START, "C:\\Program Files\\App\\app.exe", "9.9.9.9", 8443))
        self.assertEqual((c["time"], c["program"], c["server"], c["port"]), (START, "app.exe", "9.9.9.9", 8443))

    def test_events_cut_in_two_by_the_pipe(self):
        text = "".join(connect(START + n, "C:\\a.exe", "9.9.9.9") for n in range(20))
        for size in (1, 7, 500, 4096):
            pieces = [text[at:at + size] for at in range(0, len(text), size)]
            self.assertEqual(len(report.read_week(report.read_events(pieces))), 20)

    def test_half_an_event_at_the_end_is_left_out(self):
        text = connect(START, "C:\\a.exe", "9.9.9.9") + connect(START, "C:\\a.exe", "9.9.9.9")[:700]
        self.assertEqual(len(report.read_week(report.read_events([text]))), 1)

    def test_only_what_this_pc_started_itself_and_only_the_internet(self):
        self.assertEqual(week(connect(START, "C:\\a.exe", "9.9.9.9", initiated="False")), [])
        home = connect(START, "C:\\a.exe", "192.168.1.1", 53)
        self.assertEqual(week(home), [])
        self.assertEqual(len(week(home, local=True)), 1)

    def test_the_server_gets_the_name_the_program_asked_for(self):
        [c] = week(ask(START, "Api.Example.net", "type:  5 cdn.example.org;::ffff:9.9.9.9;2620:fe::fe;"),
                   connect(START + 0.1, "C:\\a.exe", "9.9.9.9"))
        self.assertEqual((c["server"], c["asked"]), ("api.example.net", True))

    def test_two_names_for_one_address(self):
        found = week(ask(START, "one.example", "9.9.9.9;"), connect(START + 0.1, "C:\\a.exe", "9.9.9.9"),
                     ask(START + 60, "two.example", "9.9.9.9;"), connect(START + 60.1, "C:\\a.exe", "9.9.9.9"))
        self.assertEqual([c["server"] for c in found], ["one.example", "two.example"])

    def test_a_name_asked_for_after_the_connection_does_not_count(self):
        [first, _] = week(ask(START, "one.example", "9.9.9.9;"), connect(START + 60, "C:\\a.exe", "9.9.9.9"),
                          ask(START + 60.5, "two.example", "9.9.9.9;"), connect(START + 61, "C:\\a.exe", "9.9.9.9"))
        self.assertEqual(first["server"], "one.example")
        # Unless it's the first one, and only the clocks of the two events differ.
        [c] = week(connect(START, "C:\\a.exe", "9.9.9.9"), ask(START + 0.2, "one.example", "9.9.9.9;"))
        self.assertEqual(c["server"], "one.example")

    def test_two_names_with_the_same_addresses(self):
        # Seen on a real computer: both names lead to both addresses, and Windows only asks once in a while.
        found = week(ask(START, "one.example", "::ffff:9.9.9.1;::ffff:9.9.9.2;"), connect(START, "C:\\a.exe", "9.9.9.1"),
                     ask(START + 5, "two.example", "::ffff:9.9.9.2;::ffff:9.9.9.1;"), connect(START + 5, "C:\\a.exe", "9.9.9.2"),
                     connect(START + 7, "C:\\a.exe", "9.9.9.1"), connect(START + 9, "C:\\a.exe", "9.9.9.2"))
        self.assertEqual([c["server"] for c in found], ["one.example", "two.example", "one.example", "two.example"])

    def test_connections_at_the_same_moment_are_one_call(self):
        # Also seen on a real computer: one connection, two seconds later five at once, and that every 15 seconds.
        moments = [15.02 * n + t for n in range(40) for t in (n % 3 * 0.01, *(2.08 + n % 7 * 0.02 + 0.001 * i for i in range(5)))]
        [card] = report.build(week(*(connect(START + t, "C:\\a.exe", "9.9.9.1") for t in moments)), {}, lambda files: {})["cards"]
        self.assertEqual((card["every"], card["calls"], card["rounds"]), ("15 s", 80, 2))

    def test_a_hyphen_is_not_a_name(self):
        found = week(connect(START, "C:\\a.exe", "9.9.9.9", DestinationHostname="-"), connect(START, "C:\\a.exe", "8.8.4.4", DestinationHostname="-"))
        self.assertEqual(sorted(c["server"] for c in found), ["8.8.4.4", "9.9.9.9"])

    def test_tcp_and_udp_are_two_things(self):
        found = week(connect(START, "C:\\a.exe", "9.9.9.9"), connect(START, "C:\\a.exe", "9.9.9.9", Protocol="udp"),
                     connect(START, "C:\\a.exe", "9.9.9.9", 123, Protocol="udp"))
        self.assertEqual([(c["port"], c["note"]) for c in found], [(443, ""), ("443 (UDP)", ""), ("123 (UDP)", "NTP (clock sync)")])

    def test_a_name_that_another_program_asked_for_does_not_count(self):
        [c] = week(ask(START, "other.example", "9.9.9.9;", guid="{2}"),
                   connect(START + 1, "C:\\a.exe", "9.9.9.9", DestinationHostname="dns9.quad9.net"))
        self.assertEqual((c["server"], c["asked"]), ("dns9.quad9.net", False))

    def test_a_windows_service_and_a_script_get_their_names(self):
        host = "C:\\Windows\\System32\\svchost.exe"
        found = week(event(1, START, ProcessGuid="{5}", Image=host, CommandLine=host + " -k netsvcs -p -s wuauserv"),
                     event(1, START, ProcessGuid="{6}", Image="C:\\Py\\pythonw.exe",
                           CommandLine='"C:\\Py\\pythonw.exe" "C:\\my tools\\plant.py" www.example.org'),
                     connect(START + 1, host, "9.9.9.9", guid="{5}"), connect(START + 2, "C:\\Py\\pythonw.exe", "9.9.9.9", guid="{6}"),
                     connect(START + 3, host, "9.9.9.9", guid="{7}"))
        self.assertEqual([c["program"] for c in found], ["svchost.exe (wuauserv)", "pythonw.exe (plant.py)", "svchost.exe"])

    def test_an_update_in_a_new_folder_is_the_same_program(self):
        names = report.program_names({"C:\\Users\\me\\AppData\\Local\\Discord\\app-1.0.9180\\Discord.exe",
                                      "C:\\Users\\me\\AppData\\Local\\Discord\\app-1.0.9181\\Discord.exe"})
        self.assertEqual(set(names.values()), {"Discord.exe"})

    def test_two_programs_with_one_name(self):
        names = report.program_names({"C:\\Program Files\\One\\update.exe", "C:\\Program Files\\Two\\app-2.1\\update.exe"})
        self.assertEqual(sorted(names.values()), ["update.exe in C:\\Program Files\\One", "update.exe in C:\\Program Files\\Two\\app-*"])

    def test_a_copy_of_a_windows_program_in_another_folder_is_another_program(self):
        real, copy = "C:\\Windows\\System32\\svchost.exe", "C:\\Users\\me\\AppData\\Roaming\\System32\\svchost.exe"
        found = week(connect(START, real, "9.9.9.9"), connect(START + 1, copy, "9.9.9.9", guid="{2}"))
        self.assertEqual(len({c["program"] for c in found}), 2)
        self.assertEqual(report.program_names({"C:\\Py\\python3.14.exe"}), {"C:\\Py\\python3.14.exe": "python3.14.exe"})

    def test_letters_that_xml_writes_differently(self):
        [c] = week(connect(START, "C:\\Müller & Söhne\\a.exe", "9.9.9.9"))
        self.assertEqual(c["file"], "C:\\Müller & Söhne\\a.exe")


class Report(unittest.TestCase):
    def make(self, signed=lambda files: {}, planted=None):
        rng, events = random.Random(4), []
        for n in range(400):                                 # a timer, and somebody who browses
            events.append((START + 600 * n + rng.uniform(-15, 15), "C:\\Users\\me\\AppData\\Local\\App\\app.exe", "9.9.9.9"))
        when = START
        for _ in range(400):
            when += rng.expovariate(1 / 600)
            events.append((when, "C:\\Program Files\\Browser\\browser.exe", "8.8.4.4"))
        return report.build(week(*[connect(*e) for e in sorted(events)]), planted or {}, signed)

    def test_the_timer_is_on_the_list_and_the_browser_is_not(self):
        cards = self.make()["cards"]
        self.assertEqual([(c["program"], c["server"], c["programs"]) for c in cards], [("app.exe", "9.9.9.9", 1)])
        self.assertIn("Only this program calls it.", cards[0]["why"])
        self.assertTrue(20 <= len(cards[0]["strokes"]) <= 30)
        self.assertTrue(all(0 <= s <= 1 for s in cards[0]["strokes"]))

    def test_what_nobody_signed_comes_first(self):
        file = "C:\\Program Files\\App\\app.exe"
        self.assertEqual(report.group(file, {"status": "NotSigned"}), 0)
        self.assertEqual(report.group("C:\\Users\\me\\AppData\\Local\\App\\app.exe", {"status": "Valid"}), 1)
        self.assertEqual(report.group(file, {"status": "Valid"}), 2)
        self.assertEqual(report.group(file, {"status": ""}), 0)                          # the file is gone
        self.assertEqual(report.group("D:\\Games\\game.exe", {"status": "Valid"}), 1)
        self.assertEqual(report.group("C:\\Windows\\Temp\\a.exe", {"status": "Valid"}), 1)

    def test_a_planted_timer_is_recognized(self):
        python = "C:\\Py\\pythonw.exe"
        events = [event(1, START, ProcessGuid="{6}", Image=python, CommandLine=f'"{python}" "C:\\x\\plant.py" own.example')]
        for n in range(300):
            events += [ask(START + 300 * n, "own.example", "9.9.9.9;", python, "{6}"), connect(START + 300 * n + 0.1, python, "9.9.9.9", guid="{6}")]
        [test] = report.build(week(*events), {"own.example": [(START, 300.0, 0.0)] * 300})["planted"]
        self.assertEqual((test["seen"], test["place"], test["points"]), (300, 1, 100))

    def test_the_page_holds_the_report_and_no_loose_html(self):
        made = self.make()
        made["cards"][0]["server"] = "</script><b>"
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "my-week", "report.html")
            report.write_page(made, path)
            with open(path, encoding="utf-8") as f:
                page = f.read()
        self.assertNotIn("</script><b>", page)
        self.assertNotIn("null/*the report*/", page)


class Clock:
    """A clock that jumps ahead instead of waiting."""
    def __init__(self):
        self.now = START

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Planting(unittest.TestCase):
    def test_every_server_has_its_own_timer(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "my-week", "planted.csv")
            plant.run(["one.example", "two.example", "three.example"], rounds=2000, clock=Clock(), call=lambda server: "200", path=path)
            with open(path, encoding="utf-8", newline="") as f:
                rows = list(csv.DictReader(f))
            planted = report.read_planted(path=path)
            later = report.read_planted(since=START + 86400, path=path)
        self.assertEqual(len(rows), 2000)
        self.assertEqual(plant.call("https://www.example.org/"), "InvalidURL")           # and no crash
        self.assertEqual(min(calls[0][0] for calls in later.values()) >= START + 86400, True)     # an earlier week doesn't count
        gaps = {server: [b[0] - a[0] for a, b in zip(calls, calls[1:])] for server, calls in planted.items()}
        self.assertTrue(all(abs(g - 300) < 0.01 for g in gaps["one.example"]))
        self.assertTrue(all(479 < g < 721 for g in gaps["two.example"]))
        self.assertTrue(all(899 < g < 2701 for g in gaps["three.example"]))


if __name__ == "__main__":
    unittest.main()
