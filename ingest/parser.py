"""
ingest/parser.py - reads a CSV log file and checks every row.

Good rows are returned as a list of dictionaries.
Bad rows (missing data, wrong time format, unknown status) are NOT saved.
We just remember them in a list, so the program never crashes on dirty data.
"""

import csv
from datetime import datetime

COLUMNS = ["timestamp", "host", "src_ip", "username", "event_type", "status"]


def check_row(row):
    """Return None if the row is fine, otherwise a short reason why it is bad."""
    for name in COLUMNS:
        if row[name] == "":
            return "missing " + name
    try:
        datetime.strptime(row["timestamp"], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return "bad timestamp"
    if row["status"] not in ("success", "failure"):
        return "unknown status"
    return None


def load_csv(path):
    """Read the file. Returns (good_rows, bad_rows)."""
    good, bad = [], []
    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        missing = [c for c in COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError("CSV is missing columns: " + ", ".join(missing))
        for line_no, row in enumerate(reader, start=2):   # line 1 is the header
            clean = {name: (row.get(name) or "").strip() for name in COLUMNS}
            clean["status"] = clean["status"].lower()
            reason = check_row(clean)
            if reason:
                bad.append((line_no, reason))
            else:
                good.append(clean)
    return good, bad
