# Looking for malware that calls home on a timer

Malware often calls the attacker’s server on a timer. Security teams call that beaconing. This tool reads the log of a network and lists the computers that seem to call a server on a timer. It can’t tell malware from ordinary software, so a person still has to look at each one.

**[Can you spot it? Try it on LennyPaz.com](https://LennyPaz.com/work/calling-home/)**

[![A printed log with a row of strokes for each of four PCs. In the third row they’re all 80 seconds apart, and it’s circled in red pencil.](docs/calling-home.jpg)](https://LennyPaz.com/work/calling-home/)

## What it found, and what it missed

I set it up with 8 recordings and then tested it on 47 others. On 46 of those, I compared it with [RITA](https://github.com/activecm/rita), a well-known free tool for this job.

| | This tool | RITA |
|---|---:|---:|
| Real malware, in 34 small recordings: found | 5 of 8 | 5 of 8 |
| Malware that a lab imitated, in the same ones: found | 4 of 5 | 5 of 5 |
| Real malware, in 13 recordings of a Czech university’s network: found | 5 of 13 | 8 of 13 |
| **Together** | **14 of 26** | **18 of 26** |
| Alerts in the small recordings, without the hacking competition | 383 | 1,156 |
| Alerts on the university network | 3,818 | 62,826 |

- **It only sees timers.** Some malware called just a few times, or at uneven times. Some kept one connection open the whole time, and the tool can’t see a timer inside a connection.
- **Not every timer is malware.** On a network with hundreds of computers, there are thousands of harmless ones. The list starts with servers that only one computer calls, but a person still has to look at each one.
- **What counts for RITA.** A line rated Medium or higher counts as an alert. I had planned to count only High or Critical, but RITA lowers everything in a recording of a single computer, so Medium is fairer to it. With High or Critical only, it found 11 of 26, with 210 and 6,986 alerts.
- **What’s unfair to RITA.** It looks at names, too, and I only had flow records of the university network, which have none. It also rates other things, like connections that stay open, so not every line is about a timer. And a server that at least half of the computers call loses points. In a recording of a single computer, that’s every server. RITA’s many alerts nearly all come from the university network and the lab network. In the other small recordings, it has fewer than this tool, 179 against 206.

### The rule I took over from RITA

On a day with BitTorrent, this tool raised 151 alerts, and RITA rated none of those lines. RITA gives fewer points to a timer that soon stops. So now an alert needs a timer that covers at least a tenth of the log, or that still runs when the log ends.

I chose that rule with the recordings I already knew. There it cut the alerts on ordinary devices from 171 to 16 and lost nothing. Then I tried it on the university network, which was new. It lost nothing there, either, but it only cut the alerts from 4,049 to 3,818. Most of the timers on a big network do go on for hours.

### The first test: 12 recordings

| Recording | Hours | Calling home | Found | Other alerts |
|---|---:|---:|---:|---:|
| **Real malware** | | | | |
| Torii (IoT-23, 21-1) | 23.9 | 1 | 1 | 3 |
| Muhstik (IoT-23, 3-1) | 36.1 | 1 | 0 | 5 (before the rule 22) |
| A trojan (IoT-23, 42-1) | 8.4 | 1 | 0 | 2 |
| Remcos (CTU-SME-11) | 0.1 | 1 | 1 | 0 |
| **Copies of its traffic, made in a lab** | | | | |
| Taidoor (Active Countermeasures) | 24 | 1 | 1 | 2 |
| Numinon (Active Countermeasures) | 24 | 1 | 1 | 1 |
| ZetaSwitch (Active Countermeasures) | 24 | 1 | 0 | 1 |
| A lab network (test data of RITA) | 24 | 2 | 2 | 175 (before the rule 176) |
| **Ordinary devices** | | | | |
| A smart speaker (IoT-23) | 5.5 | 0 | | 3 |
| A smart door lock (IoT-23) | 1.4 | 0 | | 0 |
| A Windows 7 computer (CTU-SME-11) | 24 | 0 | | 0 |
| **Nobody has marked what’s in it** | | | | |
| 21 minutes of a hacking competition (WRCCDC 2018), a million connections, with `--local` | 0.4 | | | 3,196 |

One of these recordings also helped me fix a rule. The hacking competition isn’t in the comparison with RITA.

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
| Five days | 24 to 28 each | 0 | | 13 (before the rule 17) |
| A day with BitTorrent | 24.7 | 0 | | 0 (before the rule 151) |

- **Trickbot.** Most of the servers in its alerts never answered, or refused the call. What gave it away is that it kept trying, on a timer. The 21 other alerts are for other servers that the same computer called, and the authors mark everything it sends as malicious.
- **Cridex** called its servers hundreds of times a day, but at uneven times.
- **Calls from outside.** Some of the ordinary computers can be reached from the internet, and computers out there try them on a timer. These 45 alerts aren’t in the table, because the tool is meant for calls that go out. With `--inside`, it leaves them out by itself.

### The third test: 13 recordings of a Czech university’s network

[CTU-13](https://www.stratosphereips.org/datasets-ctu13) is from 2011. On a Czech university’s network with hundreds of other computers, the Stratosphere Laboratory infected one or more on purpose, and marked every flow. Again, the rules for counting were set first, and the tool wasn’t changed afterward. RITA ran after this tool, with its own rule for counting set before. The numbers are the place of the attacker’s server in each tool’s list.

| Recording | Hours | Computers | This tool: place, alerts | RITA: place, rating |
|---|---:|---:|---|---|
| 42, Neris | 6.1 | 393 | 129 of 312 | 2,056, Medium |
| 43, Neris | 4.2 | 359 | 104 of 245 | 306, High |
| 44, Rbot | 66.8 | 415 | not in 920: one connection stays open | not rated that high |
| 45, Rbot | 4.5 | 325 | not in 198: 72 points | not rated that high |
| 46, Virut | 0.5 | 240 | not in 48: 70 points | 113, Medium |
| 47, Menti | 2.2 | 331 | not in 105: 74 points | 249, High |
| 48, Sogou | 0.4 | 284 | not in 46: 19 calls in four minutes | not rated that high |
| 49, Murlo | 19.5 | 416 | 45 of 665 | 36, Critical |
| 50, Neris on ten computers | 5.6 | 370 | 145 of 329 | 277, Critical |
| 51, Rbot on ten computers | 5.1 | 373 | not in 230: one connection stays open | 4,052, Medium |
| 52, Rbot on three computers | 0.3 | 253 | not in 70: one connection stays open | not rated that high |
| 53, NSIS.ay on three computers | 1.7 | 284 | not in 64: it waits to be called | not rated that high |
| 54, Virut | 16.4 | 366 | 156 of 586 | 1,392, Medium |

These recordings are flows made by Argus, not a Zeek log. A flow can hold several tries of the same call, so the numbers can’t be compared with those of the first two tests. For RITA I wrote them as a `conn.log`.

### Where the attacker’s server stands in the first 34

| Computer | This tool | RITA |
|---|---|---|
| Torii | 1 | 1, High, for a connection that stays open |
| Muhstik | not in it | not in it |
| A trojan | not in it | not rated |
| Remcos | 1 | 1, High |
| Taidoor | 3 | 2, Medium |
| Numinon | 2 | 2, Medium |
| ZetaSwitch | not in it | 2, High |
| Lab network, the timer | 6 | 8, High |
| Lab network, the DNS tunnel | 1 in the second part | 1, Critical |
| Dridex, five days | 1 every day | 1 every day, High |
| Trickbot, five days | 2 to 9 | 3 to 7, High |
| Cridex, five days | not in it | 1 or 2, but only Low or not rated |
| njRAT | 1 | 1, Medium |

I ran RITA 5.1.3 on December 30, 2026, with its default settings and every log that a recording has. Its online list of bad addresses was off, and I told it which network is the inside one.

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

- `--all` to see what isn’t an alert
- `--local` to include addresses that aren’t on the internet
- `--inside 198.51.100.0/24` to name your own network, if it has public addresses. Then only calls from inside to outside count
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

An alert needs 75 points, and a timer that covers at least a tenth of the log or still runs when the log ends. Servers that only one computer calls come first.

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

The tests use [IoT-23](https://www.stratosphereips.org/datasets-iot23), CTU-SME-11, [CTU-13](https://www.stratosphereips.org/datasets-ctu13) and the security data sets for testing by the Stratosphere Laboratory, recordings by Active Countermeasures, the test data of [RITA](https://github.com/activecm/rita), and WRCCDC 2018. None of them is stored here.

`example.csv` is made from the [IoT-23](https://www.stratosphereips.org/datasets-iot23) and CTU-SME-11 data sets of the Stratosphere Laboratory, Czech Technical University in Prague ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). I cut out an hour for each computer and replaced the addresses.

## License

[MIT](LICENSE) for the code. `example.csv` stays under CC BY 4.0, like the recordings it’s made from.
