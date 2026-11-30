from typing import Any, Dict, Optional


def alert_enabled(cfg: Optional[Dict[str, Any]]) -> bool:
    """
    The single place that decides whether alerts are generated: alert.enabled, true when cfg is None,
    the alert section or the key is missing, the section is empty (`alert:` or `alert: {}`), or the
    key is left empty (`enabled:`). Always returns a bool.

    A section that is not a mapping, or an `enabled` that is not true/false, is rejected by
    load_config() at start-up; this function does not re-validate them.
    """
    section = (cfg or {}).get("alert") or {}
    enabled = section.get("enabled", True)
    return True if enabled is None else bool(enabled)
