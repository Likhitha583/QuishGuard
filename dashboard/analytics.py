
from database.history import get_all_scans, get_recent_scans


def get_scan_analytics():
    """
    Calculate scan statistics from the database.
    """

    scans = get_all_scans()

    total_scans = len(scans)

    safe_count = 0
    suspicious_count = 0
    dangerous_count = 0

    for scan in scans:
        verdict = (scan.get("verdict") or "").strip().lower()

        if verdict == "safe":
            safe_count += 1

        elif verdict == "suspicious":
            suspicious_count += 1

        elif verdict == "dangerous":
            dangerous_count += 1

    return {
        "total_scans": total_scans,
        "safe": safe_count,
        "suspicious": suspicious_count,
        "dangerous": dangerous_count
    }


def get_recent_scan_history(limit=10):
    """
    Return the latest scan records.
    """

    return get_recent_scans(limit)
