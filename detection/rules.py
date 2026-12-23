"""
detection/rules.py - detection rules for the Security Log Analyzer.

Every rule works the same way:
  input : the list of events (from db.get_events)
  output: a list of alerts
An alert is a dictionary with: timestamp, rule_name, severity, src_ip,
description, evidence   (same names as the alerts table in db.py)
"""

from datetime import datetime, timedelta

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def to_time(text):
    """Turn the text '2026-12-21 03:12:05' into a real date/time we can compare."""
    return datetime.strptime(text, TIME_FORMAT)


def make_alert(timestamp, rule_name, severity, src_ip, description, evidence):
    return {
        "timestamp": timestamp,
        "rule_name": rule_name,
        "severity": severity,
        "src_ip": src_ip,
        "description": description,
        "evidence": evidence,
    }


def failed_logins(events, limit=5, window_seconds=60):
    """RULE 1: too many failed logins from one IP in a short time (brute force).

    Alert if one IP has `limit` or more failures within `window_seconds`.
    """
    # Step 1: collect the failure times of each IP address
    failures_by_ip = {}
    for e in events:
        if e["status"] == "failure":
            failures_by_ip.setdefault(e["src_ip"], []).append(to_time(e["timestamp"]))

    alerts = []
    for ip, times in failures_by_ip.items():
        times.sort()
        i = 0
        while i < len(times):
            # Step 2: count the failures that happen inside the window starting at times[i]
            window_end = times[i] + timedelta(seconds=window_seconds)
            in_window = [t for t in times[i:] if t <= window_end]
            if len(in_window) >= limit:
                alerts.append(make_alert(
                    times[i].strftime(TIME_FORMAT), "repeated_failed_logins", "medium", ip,
                    "Possible brute-force attack",
                    f"{len(in_window)} failed logins within {window_seconds} seconds"))
                i += len(in_window)     # skip this burst so we don't alert twice for it
            else:
                i += 1
    return alerts


def success_after_failures(events, min_failures=3, window_seconds=300):
    """RULE 2: a successful login right after several failures.

    This can mean the attacker finally guessed the password, so it is more serious.
    """
    alerts = []
    for e in events:
        if e["status"] != "success":
            continue
        success_time = to_time(e["timestamp"])
        start = success_time - timedelta(seconds=window_seconds)

        # count earlier failures by the same IP for the same user
        count = 0
        for other in events:
            if (other["status"] == "failure"
                    and other["src_ip"] == e["src_ip"]
                    and other["username"] == e["username"]
                    and start <= to_time(other["timestamp"]) < success_time):
                count += 1

        if count >= min_failures:
            alerts.append(make_alert(
                e["timestamp"], "success_after_failures", "high", e["src_ip"],
                f"User '{e['username']}' logged in after repeated failures",
                f"{count} failures in the {window_seconds} seconds before the successful login"))
    return alerts


# Event types that count as a "privileged account change" (rule 3)
PRIVILEGED_EVENTS = ("privilege_change", "account_created", "added_to_admin", "password_reset_admin")


def privileged_account_change(events, change_types=PRIVILEGED_EVENTS):
    """RULE 3: a privileged account change happened (account created, admin rights given...).

    We alert on every successful event whose event_type is in `change_types`.
    A failed attempt is NOT alerted here, because nothing was actually changed.
    """
    alerts = []
    for e in events:
        if e["event_type"] in change_types and e["status"] == "success":
            alerts.append(make_alert(
                e["timestamp"], "privileged_account_change", "high", e["src_ip"],
                f"Privileged change '{e['event_type']}' on account '{e['username']}'",
                f"event_type={e['event_type']}, user={e['username']}, host={e['host']}, at {e['timestamp']}"))
    return alerts


def unusual_volume(events, limit=20, window_seconds=60):
    """RULE 4: unusually many events from one IP in a short time.

    Alert if one IP produces MORE than `limit` events (of any kind)
    within `window_seconds`. Both numbers can be changed.
    """
    # Step 1: collect the event times of each IP address
    times_by_ip = {}
    for e in events:
        times_by_ip.setdefault(e["src_ip"], []).append(to_time(e["timestamp"]))

    alerts = []
    for ip, times in times_by_ip.items():
        times.sort()
        i = 0
        while i < len(times):
            # Step 2: count events inside the window that starts at times[i]
            window_end = times[i] + timedelta(seconds=window_seconds)
            in_window = [t for t in times[i:] if t <= window_end]
            if len(in_window) > limit:
                alerts.append(make_alert(
                    times[i].strftime(TIME_FORMAT), "unusual_activity_volume", "medium", ip,
                    "Unusually high number of events from one source",
                    f"{len(in_window)} events within {window_seconds} seconds (limit is {limit})"))
                i += len(in_window)     # skip this burst so we don't alert twice for it
            else:
                i += 1
    return alerts
