# What does my own PC call on a timer?

The tool in this repo reads the log of a network. This part does the same for one Windows PC. Microsoft’s [Sysmon](https://learn.microsoft.com/windows/security/operating-system-security/sysmon/overview) writes down which program connects to which server. After a week, a report lists the programs that do it on a timer, and you find out what each one is.

Sysmon writes down three things: every connection to a server, every name that a program looks up, and what programs such as Python and PowerShell were started with. It doesn’t see what was sent. The log and the report stay on your PC.

## What you need

- A Windows 11 PC that’s up to date, and an administrator account on it, best the one you use every day. Since spring 2026 Sysmon is part of Windows 11. For an older Windows, start.ps1 tells you where to download it. The downloaded one shows its license the first time.
- Python 3.8 or newer.
- This folder in a place that isn’t in OneDrive. Otherwise your report would be uploaded.

## The week

Right-click the Start button and choose Terminal (Admin). Go to this folder, for example with `cd C:\calling-home\windows`. All four steps need that kind of terminal, because only an administrator may read Sysmon’s log.

**1. Start**

```
powershell -ExecutionPolicy Bypass -File start.ps1 -Plant "www.example.org"
```

Instead of `www.example.org`, write a server of your own, or up to three with commas between them. Pick ones that live in different places, because the report can mix up two names with the same address. The PC then calls them on a timer:

- the first every 5 minutes
- the second every 10 minutes, up to 20% earlier or later
- the third every 30 minutes, up to 50% earlier or later

So at the end you know if the report finds a timer that’s really there. Expect it to miss the third one, which is there to show the limit. Without `-Plant` it only watches.

Restart the PC once. Then use it as always.

**2. Check after an hour**

```
python report.py --check
```

If Windows can’t find `python`, type `py` instead.

**3. After a week**

```
python report.py
```

It writes `my-week\report.html`. Open it and look up every line: who made the program, whose server it is, and if the rhythm fits. “Save my notes” puts your notes into a file, and “Open my notes” brings them back, also in a later report.

**4. Stop**

```
powershell -ExecutionPolicy Bypass -File stop.ps1
```

That empties the log, turns Sysmon off and ends the planted calls. It only undoes what start.ps1 did. What stays is this folder with your report, and the notes you saved.

## Good to know

- The report names the servers your programs call, so it says a lot about you. Don’t send it to anybody. “Copy the numbers” on the page has no names in it. The links on the page open websites such as VirusTotal, and those see what you look up.
- Sysmon asks your DNS server for the name of every address. The report only uses it if the program didn’t ask Windows for a name itself. With browsers that’s often so.
- Connections less than a second apart count as one call, because many programs open several at once.
- Windows remembers an answer from the DNS server for some minutes, and Sysmon only sees the new questions. So if a program uses two names that lead to the same address, the report can mix them up.
- A program that opens one connection and keeps it open isn’t on the list. The same goes for a call that nobody answers, because Sysmon only writes down connections that worked.
- The points work as in the tool above, but Sysmon doesn’t say how much was sent, so the other three parts share those points. The limit of 75 points comes from recordings of networks. For a single PC, the timers you plant are its first test.
- The log takes up to 1 GB. If `--check` says “Since” a later day than your start, the log was full and the oldest days are gone.
