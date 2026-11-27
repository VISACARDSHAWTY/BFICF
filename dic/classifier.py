CRITICAL_THRESHOLD = 8


def classify_values(incident_type: str, severity: int) -> str:
    incident_type = str(incident_type).upper()
    if incident_type not in ("CYBER", "HARDWARE", "SOFTWARE"):
        raise ValueError("Unsupported incident type")
    return f"CRITICAL_{incident_type}" if severity >= CRITICAL_THRESHOLD else incident_type


def classify_incident(incident: dict) -> str:
    return classify_values(incident["incident_type"], incident["severity"])
