import re

from dic.config import MAX_VECTOR_BYTES
from dic.models import IncidentRequest
from gateway.hashing import canonical_json
from gateway.utils import is_hash_ref

ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def validate_incident(incident: IncidentRequest) -> dict:
    data = incident.model_dump()

    data["incident_id"] = data["incident_id"].strip()
    if not data["incident_id"]:
        raise ValueError("Incident ID cannot be empty")

    if is_hash_ref(data["incident_id"]):
        raise ValueError("Incident ID must not look like a 0x…64-hex hash (reserved for hash references)")

    if not ID_PATTERN.match(data["incident_id"]):
        raise ValueError("Incident ID may only contain letters, digits and . _ : - (max 128 characters)")

    if not data["incident_vector"]:
        raise ValueError("Incident Vector cannot be empty")

    try:
        size = len(canonical_json(data["incident_vector"]))
        for item in data["evidence"]:
            canonical_json(item)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Incident data is not canonically serialisable: {exc}") from exc

    if size > MAX_VECTOR_BYTES:
        raise ValueError(f"Incident Vector too large ({size} > {MAX_VECTOR_BYTES} bytes)")

    return data
