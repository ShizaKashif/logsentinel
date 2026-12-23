"""
main.py - runs the whole program.
Usage:  python main.py data/sample_logs.csv
"""

import os
import sys
from collections import Counter

import db
from ingest.parser import load_csv
from detection.rules import (failed_logins, success_after_failures,
                             privileged_account_change, unusual_volume)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "data/sample_logs.csv"

    if os.path.exists(db.DB_FILE):      # start fresh on every run
        os.remove(db.DB_FILE)
    conn = db.connect()

    # 1. Read the file and save the good rows
    events, bad_rows = load_csv(path)
    for e in events:
        db.insert_event(conn, **e)      # e has the same keys insert_event expects

    # 2. Run the detection rules on the saved events
    all_events = db.get_events(conn)
    alerts = (failed_logins(all_events) + success_after_failures(all_events)
              + privileged_account_change(all_events) + unusual_volume(all_events))

    # 3. Save the alerts
    for a in alerts:
        db.insert_alert(conn, **a)

    # 4. Show a summary
    print("File:", path)
    print("Events saved    :", len(events))
    print("Bad rows skipped:", len(bad_rows))
    for line_no, reason in bad_rows:
        print("   line", line_no, "->", reason)
    print("Alerts found    :", len(alerts))
    print()
    print("Alerts by severity:", dict(Counter(a["severity"] for a in alerts)))
    print("Alerts by rule    :", dict(Counter(a["rule_name"] for a in alerts)))
    print()
    for a in db.get_alerts(conn):
        print(f"   [{a['severity']}] {a['rule_name']} | {a['src_ip']} | {a['evidence']}")


if __name__ == "__main__":
    main()
