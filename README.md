# Looking for malware that calls home on a timer

Malware often calls the attacker’s server on a timer. Security teams call that beaconing. This tool reads the log of a network and lists the computers that seem to call a server on a timer. It can’t tell malware from ordinary software, so a person still has to look at each one.

**[Can you spot it? Try it on LennyPaz.com](https://LennyPaz.com/work/calling-home/)**

[![A printed log with a row of strokes for each of four PCs. In the third row they’re all 80 seconds apart, and it’s circled in red pencil.](docs/calling-home.jpg)](https://LennyPaz.com/work/calling-home/)

## What it found, and what it missed

I set it up with 8 recordings and then tested it twice, on 34 others. It found 9 of 13 computers that were calling home. The four it missed called only a few times, or at uneven times.

Eight of the 13 had real malware on them, and it found five of those. The other five are copies of malware’s traffic, made in a lab. One of the 34 recordings also helped me fix a rule, so take 9 of 13 as a first number, not as a promise.

Not every timer is malware. In a recording of a lab network, it raised 178 alerts in one day, and only two were the ones I was looking for. So the list starts with servers that only one computer calls. That moved one of the two from place 72 to place 6. The other one hides in DNS traffic, and comes first in the second part of the list, for ports that often run on a timer.

### The first test: 12 recordings

| Recording | Hours | Calling home | Found | Other alerts |
|---|---:|---:|---:|---:|
| **Real malware** | | | | |
| Torii (IoT-23, 21-1) | 23.9 | 1 | 1 | 3 |
| Muhstik (IoT-23, 3-1) | 36.1 | 1 | 0 | 22 |
| A trojan (IoT-23, 42-1) | 8.4 | 1 | 0 | 2 |
| Remcos (CTU-SME-11) | 0.1 | 1 | 1 | 0 |
| **Copies of its traffic, made in a lab** | | | | |
| Taidoor (Active Countermeasures) | 24 | 1 | 1 | 2 |
| Numinon (Active Countermeasures) | 24 | 1 | 1 | 1 |
| ZetaSwitch (Active Countermeasures) | 24 | 1 | 0 | 1 |
| A lab network (test data of RITA) | 24 | 2 | 2 | 176 |
| **Ordinary devices** | | | | |
| A smart speaker (IoT-23) | 5.5 | 0 | | 3 |
| A smart door lock (IoT-23) | 1.4 | 0 | | 0 |
| A Windows 7 computer (CTU-SME-11) | 24 | 0 | | 0 |
| **Nobody has marked what’s in it** | | | | |
| 21 minutes of a hacking competition (WRCCDC 2018), a million connections, with `--local` | 0.4 | | | 3,196 |

### The second test: 22 recordings

The rules for counting were set before this test, and nothing was changed in the tool. The recordings are the [security data sets for testing](https://github.com/stratosphereips/security-datasets-for-testing) of the Stratosphere Laboratory, where the authors marked which calls went to the attackers.

| Recording | Hours | Calling home | Found | Other alerts |
|---|---:|---:|---:|---:|
| **Real malware** | | | | |
| Dridex, five days | 24 each | 1 | 1, on every day | 0 |
| Trickbot, five days | 24 each | 1 | 1, on every day | 21 a day |
| Cridex, five days | 24 each | 1 | 0 | 1 |
| njRAT | 0.8 | 1 | 1 | 0 |
| **Ordinary computers** | | | | |
| Five days | 24 to 28 each | 0 | | 17 |
| A day with BitTorrent | 24.7 | 0 | | 151 |

- **Trickbot.** Most of the servers in its alerts never answered, or refused the call. What gave it away is that it kept trying, on a timer. The 21 other alerts are for other servers that the same computer called, and the authors mark everything it sends as malicious.
- **Cridex** called its servers hundreds of times a day, but at uneven times.
- **Calls from outside.** Some of the ordinary computers can be reached from the internet, and computers out there try them on a timer. These 45 alerts aren’t in the table, because the tool is meant for calls that go out.

## Try it

You need Python 3.8 or newer, and nothing else.

```
python3 beacons.py example.csv
```

`example.csv` holds one real hour from each of four computers. One of them, computer F, has malware on it:

```
On a timer (1)
  100  computer-F calls server-2.example, port 50
       179 connections in rounds of 4, usual round 1 min 20 s (100% of the
       rounds fit). No data measured. Seen for 59 min 38 s. Only this computer
       calls it.

On a timer, but a known port or server (0)
```

In that recording the malware’s server never answers. So computer F tries every call again, and each call shows up as a round of 4.

With a log of your own:

```
python3 beacons.py conn.log
```

It reads the `conn.log` of [Zeek](https://zeek.org/), a free program that records the connections it sees in a network. A CSV works, too, with the columns time, source, destination, port and bytes. The time can be in seconds, as in `example.csv`, or a date and time like 2026-12-30T14:05:00.

You can add:

- `--all` to see what got too few points for an alert
- `--local` to include addresses that aren’t on the internet
- `--known known_good.example.txt` to list the servers you know separately, with your note
- `--json` to get JSON

## On your own Windows PC

[What does my own PC call on a timer?](windows/README.md) uses Microsoft’s Sysmon for a week and lists the programs that call a server on a timer. You then look up each one.

## How it gives points

It sorts the calls by computer, server and port, and measures the pauses between them. Each group needs at least 10 calls over at least two minutes.

- **Even pauses:** up to 35 points. How little do the pauses differ from the usual one? The usual one is the median, the pause in the middle, so one missed call hardly matters.
- **Pauses that fit:** up to 35 points. How many are within 15 percent of the usual pause, or of two, three or more times that? Missed calls leave pauses like those.
- **Similar sizes:** up to 15 points. How little does the amount of data differ? If Zeek gives no size, as for most calls of a single packet, that counts as 0 bytes. If a log has no sizes at all, the other three share these points.
- **Time:** up to 15 points. How much of the whole log do the calls cover?

If the pauses repeat in rounds of up to six calls, and there are at least ten rounds, it measures from round to round.

From 75 points on, it raises an alert. Servers that only one computer calls come first.

### How random may the pauses be?

Some malware changes its pauses at random, to hide. I made up logs of a whole day with a call about every minute, 200 for each field of this table. The numbers say how often the tool raised an alert:

| Pauses up to this much longer or shorter | 10% | 20% | 30% | 40% | 50% |
|---|---:|---:|---:|---:|---:|
| Every call of the same size | 200 | 200 | 200 | 0 | 0 |
| Calls of different sizes | 200 | 200 | 0 | 0 | 0 |

The recordings from the lab are similar. Taidoor’s pauses change by up to 35%, and the tool found it. ZetaSwitch and the slow part of Numinon change by up to 50%, and both got too few points.

A connection that stays open is a single call. It has no timer, so the tool can’t see it.

## Tests

```
python3 -m unittest
python3 -m unittest discover -s windows
```

GitHub runs them after every change, on Python 3.8 and 3.15. It also runs the Windows part on a real Windows computer: it starts Sysmon, plants a timer, and checks that the report finds it.

## Where the recordings come from

The tests use [IoT-23](https://www.stratosphereips.org/datasets-iot23), CTU-SME-11 and the security data sets for testing by the Stratosphere Laboratory, recordings by Active Countermeasures, the test data of [RITA](https://github.com/activecm/rita), and WRCCDC 2018. None of them is stored here.

`example.csv` is made from the [IoT-23](https://www.stratosphereips.org/datasets-iot23) and CTU-SME-11 data sets of the Stratosphere Laboratory, Czech Technical University in Prague ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). I cut out an hour for each computer and replaced the addresses.

## License

[MIT](LICENSE) for the code. `example.csv` stays under CC BY 4.0, like the recordings it’s made from.
