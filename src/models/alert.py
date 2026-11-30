import math
from dataclasses import MISSING, asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]

ALERT_QUALITIES = ("complete", "partial")
AlertQuality = Literal["complete", "partial"]


def is_valid_severity(name: Any) -> bool:
    """True only for one of SEVERITIES, spelled exactly (upper case)."""
    return isinstance(name, str) and name in SEVERITIES


def severity_rank(name: str) -> int:
    """Position in SEVERITIES (LOW=0 ... CRITICAL=3), so severities compare with < and >=. ValueError if unknown."""
    if not is_valid_severity(name):
        raise ValueError(f"invalid severity: {name!r} (expected one of {', '.join(SEVERITIES)})")
    return SEVERITIES.index(name)


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


MAX_EPOCH = 253402300799.0      # 9999-12-31T23:59:59 UTC: the last second datetime can format


def _is_time(v: Any) -> bool:
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(v) and 0 <= v <= MAX_EPOCH)


def _iso(epoch: float) -> str:
    """UTC ISO-8601 with milliseconds, e.g. 2023-11-14T22:13:20.250+00:00 (the style of event.timestamp_iso)."""
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="milliseconds")
    except (OverflowError, OSError, ValueError) as e:
        raise ValueError(f"cannot format {epoch!r} as a UTC timestamp: {e}") from e


@dataclass(kw_only=True)
class Alert:
    """
    One alert: the Detections of one rule on one traffic pattern, merged inside the dedup window
    (one line of alerts.jsonl).

    # --- Identity ---
    alert_id: unique id of the alert (str).

    # --- Rule (copied from the Detection) ---
    sid, rev, classtype (None when the rule has none).
    msg: "" when the Detection has none.
    priority: None when the Detection has none; severity then falls back to alert.default_severity
              and the alert is 'partial'.
    severity: one of SEVERITIES, derived from priority by alert.severity_map (severity_rank orders them).

    # --- Aggregation ---
    count: number of Detections merged into this alert, a real int >= 1 (bool is rejected).
    first_seen, last_seen: event-time epoch seconds of the first and the last merged Detection, finite,
                           0 <= t <= MAX_EPOCH (so to_dict() can always format them), first_seen <= last_seen.
                           to_dict() adds first_seen_iso / last_seen_iso.
    first_packet_id, last_packet_id: packet_id of those Detections (back-references into events.jsonl);
                           None when unknown.

    # --- Traffic ---
    src_ip, src_port, dst_ip, dst_port, protocol ('TCP' | 'UDP'), application_protocol, flow_id.
    These are the values of the first merged Detection. src_port / dst_port are None when the packet
    has no port; application_protocol is "UNKNOWN" when the Detection has none.

    # --- Evidence ---
    matched: the `matched` list of the first merged Detection (same shape as Detection.matched). The
             constructor copies the list and its dicts, so Alerts never share match details.

    # --- Quality ---
    quality: 'complete' | 'partial'. 'partial' means some information was missing or could not be
             trusted when the alert was built, and `issues` lists short reason codes
             (e.g. ["missing_flow_id"]). Invariant: quality == 'partial' <=> issues is not empty.

    Validated in __post_init__ (only what this schema defines): count, first_seen <= last_seen,
    severity, quality and issues. Mutable on purpose, like Detection: the aggregator updates
    count / last_seen / last_packet_id as more Detections arrive, and calls validate() again.
    """

    # --- Identity ---
    alert_id: str

    # --- Rule ---
    sid: int
    rev: int
    msg: str = ""
    priority: Optional[int] = None
    severity: Severity
    classtype: Optional[str] = None

    # --- Aggregation ---
    count: int = 1
    first_seen: float
    last_seen: float
    first_packet_id: Optional[int] = None
    last_packet_id: Optional[int] = None

    # --- Traffic ---
    src_ip: str
    src_port: Optional[int] = None
    dst_ip: str
    dst_port: Optional[int] = None
    protocol: str
    application_protocol: str = "UNKNOWN"
    flow_id: Optional[str] = None

    # --- Evidence ---
    matched: List[Dict[str, Any]] = field(default_factory=list)

    # --- Quality ---
    quality: AlertQuality = "complete"
    issues: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if isinstance(self.matched, list):
            self.matched = [dict(m) if isinstance(m, dict) else m for m in self.matched]
        self.validate()

    def validate(self) -> None:
        """Re-check the invariants (also used after the aggregator mutates the alert). Raises ValueError."""
        if not _is_int(self.count) or self.count < 1:
            raise ValueError(f"count must be an integer >= 1, got {self.count!r}")
        if not _is_time(self.first_seen) or not _is_time(self.last_seen):
            raise ValueError(f"first_seen and last_seen must be finite numbers in [0, {MAX_EPOCH:.0f}], "
                             f"got {self.first_seen!r}, {self.last_seen!r}")
        if self.first_seen > self.last_seen:
            raise ValueError(f"first_seen ({self.first_seen}) must not be after last_seen ({self.last_seen})")
        if not is_valid_severity(self.severity):
            raise ValueError(f"invalid severity: {self.severity!r} (expected one of {', '.join(SEVERITIES)})")
        if self.quality not in ALERT_QUALITIES:
            raise ValueError(f"invalid quality: {self.quality!r} (expected 'complete' or 'partial')")
        if not isinstance(self.issues, list) or not all(isinstance(i, str) and i for i in self.issues):
            raise ValueError(f"issues must be a list of non-empty strings, got {self.issues!r}")
        if not isinstance(self.matched, list) or not all(isinstance(m, dict) for m in self.matched):
            raise ValueError(f"matched must be a list of dicts, got {self.matched!r}")
        if (self.quality == "partial") != bool(self.issues):
            raise ValueError(f"quality {self.quality!r} does not match issues {self.issues!r}: "
                             "'partial' needs at least one issue, 'complete' needs none")

    def to_dict(self) -> Dict[str, Any]:
        """
        Dictionary for JSON logging (deep copy); inserts first_seen_iso after first_seen and
        last_seen_iso after last_seen (UTC). Raises ValueError, never OverflowError, if a time
        was mutated out of range after validation.
        """
        d: Dict[str, Any] = {}
        for k, v in asdict(self).items():
            d[k] = v
            if k == "first_seen":
                d["first_seen_iso"] = _iso(self.first_seen)
            elif k == "last_seen":
                d["last_seen_iso"] = _iso(self.last_seen)
        return d

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Alert":
        """
        Rebuild an Alert from a to_dict() record (one alerts.jsonl line). Times come from the epoch
        fields; first_seen_iso / last_seen_iso and any unknown key are ignored. Raises ValueError
        naming the missing fields, or the broken invariant, so a reader can skip a bad line.
        """
        if not isinstance(d, dict):
            raise ValueError(f"alert record must be a mapping, got {type(d).__name__}")
        required = [f.name for f in cls.__dataclass_fields__.values()
                    if f.default is MISSING and f.default_factory is MISSING]
        missing = [name for name in required if name not in d]
        if missing:
            raise ValueError(f"alert record is missing required field(s): {', '.join(missing)}")
        known = {name for name in cls.__dataclass_fields__}
        try:
            return cls(**{k: v for k, v in d.items() if k in known})
        except TypeError as e:
            raise ValueError(f"invalid alert record: {e}") from e
