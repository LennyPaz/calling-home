# Which computer is calling home?

Malware often calls the attacker’s server on a timer. Security teams call that beaconing. This tool reads the log of a network and lists the computers that seem to call a server on a timer. It can’t tell malware from ordinary software, so a person still has to look at each one.

**[Can you spot it? Try it on LennyPaz.com](https://LennyPaz.com/work/calling-home/)**

[![A metronome with a green network cable plugged into its side. On the sheet under it, one computer calls every 80 seconds.](docs/calling-home.jpg)](https://LennyPaz.com/work/calling-home/)

## What it found, and what it missed

I set it up with 8 recordings and then tried it on 12 others. There it found 6 of 9 computers that were calling home. The three it missed called only a few times, or waited a different time before every call.

Four of the nine had real malware on them, and it found two of those. The other five are copies of malware’s traffic, made in a lab. One of the 12 recordings also helped me fix a rule, so take 6 of 9 as a first number, not as a promise.

Not every timer is malware. In a lab network with 14 computers, it raised 178 alarms in one day, and only two were the ones I was looking for.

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

It reads the `conn.log` of [Zeek](https://zeek.org/), a free program that records the connections it sees in a network. A CSV works, too, with the columns time, source, destination, port and bytes.

You can add:

- `--all` to see what got too few points for an alarm
- `--local` to include addresses that aren’t on the internet
- `--known known_good.example.txt` to list the servers you know separately, with your note
- `--json` to get JSON

## How it gives points

It sorts the calls by computer, server and port, and measures the pauses between them. Each group needs at least 10 calls over at least two minutes.

- **Even pauses:** up to 35 points. How little do the pauses differ from the usual one? The usual one is the median, the pause in the middle, so one missed call hardly matters.
- **Pauses that fit:** up to 35 points. How many are within 15 percent of the usual pause, or of two, three or more times that? Missed calls leave pauses like those.
- **Similar sizes:** up to 15 points. How little does the amount of data differ? If Zeek gives no size, as for most calls of a single packet, that counts as 0 bytes.
- **Time:** up to 15 points. How much of the whole log do the calls cover?

If the pauses repeat in rounds of up to six calls, and there are at least ten rounds, it measures from round to round.

From 75 points on, it raises an alarm. Servers that only one computer calls come first.

## Tests

```
python3 -m unittest
```

GitHub runs them after every change, on Python 3.8 and 3.15.

## Where the recordings come from

`example.csv` is made from the [IoT-23](https://www.stratosphereips.org/datasets-iot23) and CTU-SME-11 data sets of the Stratosphere Laboratory, Czech Technical University in Prague ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). I cut out an hour for each computer and replaced the addresses.
