"""Display formatting for templates (DESIGN.md §7: relative dates, exact time on hover)."""

from datetime import UTC, datetime

_MINUTE = 60
_HOUR = 60 * _MINUTE
_DAY = 24 * _HOUR
_MONTH = 30 * _DAY
_YEAR = 365 * _DAY
_UNITS = ((_YEAR, "year"), (_MONTH, "month"), (_DAY, "day"), (_HOUR, "hour"), (_MINUTE, "minute"))


def humanize_delta(then: datetime, now: datetime) -> str:
    """ "3 days ago". Anything under a minute, or in the future (clock skew), is "just now"."""
    seconds = (now - then).total_seconds()
    for size, unit in _UNITS:
        if seconds >= size:
            count = int(seconds // size)
            return f"{count} {unit}{'' if count == 1 else 's'} ago"
    return "just now"


def exact_time(value: datetime) -> str:
    """Unambiguous UTC timestamp for tooltips, e.g. `2026-10-31 14:05 UTC`."""
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


_BYTE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB")
_BYTES_PER_UNIT = 1024


def humanize_bytes(value: int | None) -> str:
    """1024-based size for display, e.g. `3.0 MiB`; a missing value is an em dash."""
    if value is None:
        return "—"
    size = float(value)
    for unit in _BYTE_UNITS:
        if size < _BYTES_PER_UNIT or unit == _BYTE_UNITS[-1]:
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= _BYTES_PER_UNIT
    return f"{size:.1f} TiB"  # unreachable: the loop returns at the last unit
