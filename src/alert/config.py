from typing import Any, Dict, Optional


def alert_enabled(cfg: Optional[Dict[str, Any]]) -> bool:
    """
    The single place that decides whether alerts are generated: alert.enabled, true when the alert
    section or the key is missing, or the section is empty (`alert:` or `alert: {}`).
    """
    return (cfg.get("alert") or {}).get("enabled", True)
