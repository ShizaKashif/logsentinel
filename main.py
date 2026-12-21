"""
main.py - runs the whole program.
Usage:  python main.py data/sample_logs.csv
"""

import os
import sys

import db
from ingest.parser import load_csv


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "data/sample_logs.csv"

    if os.path.exists(db.DB_FILE):      # start fresh on every run
        os.remove(db.DB_FILE)
    conn = db.connect()

    events, bad_rows = load_csv(path)
    for e in events:
        db.insert_event(conn, **e)      # e has the same keys insert_event expects

    print("File:", path)
    print("Events saved   :", len(events))
    print("Bad rows skipped:", len(bad_rows))
    for line_no, reason in bad_rows:
        print("   line", line_no, "->", reason)


if __name__ == "__main__":
    main()
