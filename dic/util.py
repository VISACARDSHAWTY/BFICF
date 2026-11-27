import re
from collections.abc import Mapping


def norm(name):
    """'RECOVERY_VERIFIER' == 'recoveryVerifier' == 'recovery-verifier'."""
    return re.sub(r"[^a-z0-9]", "", str(name).lower())


def h(value):
    """Lower-case 0x hex for bytes / hex strings (all hashes in the DIC store use this form)."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "0x" + bytes(value).hex()
    value = str(value).lower()
    return value if value.startswith("0x") else "0x" + value


def to_jsonable(value):
    """Make web3/gateway results JSON-safe (bytes -> 0x hex, mappings/tuples recursed)."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "0x" + bytes(value).hex()
    if isinstance(value, Mapping):
        return {str(to_jsonable(k)): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if hasattr(value, "hex") and not isinstance(value, (str, int, float, bool)):
        try:
            return value.hex()
        except Exception:
            pass
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)
