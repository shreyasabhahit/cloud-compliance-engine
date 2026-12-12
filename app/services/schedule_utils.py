from datetime import datetime, timedelta, timezone
from typing import Optional


def calculate_next_scan_at(
    schedule_str: Optional[str],
    is_enabled: bool = True,
    from_time: Optional[datetime] = None,
) -> Optional[datetime]:
    """Compute the next UTC scheduled scan timestamp for an integration."""
    if not is_enabled or not schedule_str:
        return None
    now = from_time or datetime.now(timezone.utc)
    s = schedule_str.lower().strip()
    if s in {"manual", "none", "disabled"}:
        return None
    if s in {"hourly", "1h"}:
        return now + timedelta(hours=1)
    if s in {"daily", "every day", "1d"}:
        return now + timedelta(days=1)
    if s in {"weekly", "every week", "7d", "1w"}:
        return now + timedelta(days=7)
    if s in {"monthly", "every month", "30d"}:
        return now + timedelta(days=30)
    return now + timedelta(days=1)
