"""After a few minutes on a real Windows computer: did Sysmon see the planted calls, and did the report find the timer?"""
import json
import re
import sys

with open("windows/my-week/report.html", encoding="utf-8") as f:
    report = json.loads(re.search(r'id="data">(.*?)</script>', f.read(), re.S).group(1))
print(f"{report['connections']} connections, {report['programs']} programs, {len(report['cards'])} on a timer")
for card in report["cards"]:
    print(f"  {card['points']:>3}  {card['program']} calls {card['server']}:{card['port']} every {card['every']},"
          f" signed by {card['signature'].get('by') or '?'} ({card['signature'].get('status')}), {card['user']}, {card['addresses']}")
for test in report["planted"]:
    print("  planted:", test)
for test in report["planted"]:
    if not test["place"] or test["seen"] < 0.9 * test["calls"]:
        sys.exit(f"{test['server']} isn't on the list, or Sysmon missed too many of its calls.")
