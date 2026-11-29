"""No chain needed."""
import math

import pytest

import conftest  # noqa: F401  (sets the environment before gateway is imported)
from gateway import hashing, utils
from gateway.config import DOMAINS
from gateway.errors import GatewayError, GatewayRevert, TransactionTimeout


def test_commitment_is_canonical_and_prefixed():
    a = hashing.generate_commitment({"b": 1, "a": [1, 2]})
    b = hashing.generate_commitment({"a": [1, 2], "b": 1})
    assert a == b and a.startswith("0x") and len(a) == 66


def test_commitment_bytes_matches_hex_form():
    data = {"x": "é", "y": 5}
    assert "0x" + hashing.commitment_bytes(data).hex() == hashing.generate_commitment(data)


def test_domain_separation_and_salt_change_the_hash():
    d = {"k": 1}
    plain = hashing.commitment_bytes(d)
    assert hashing.commitment_bytes(d, domain="BFICF/incident/v1") != plain
    assert hashing.commitment_bytes(d, salt=b"\x01" * 32) != plain


def test_nan_is_rejected():
    with pytest.raises(ValueError):
        hashing.canonical_json({"x": math.nan})


def test_to_hex_always_prefixed():
    assert utils.to_hex(b"\x01\x02") == "0x0102"
    assert utils.to_hex("0aff") == "0x0aff"


def test_to_bytes32_validation():
    assert len(utils.to_bytes32("0x" + "11" * 32)) == 32
    with pytest.raises(ValueError):
        utils.to_bytes32("0x1234")
    with pytest.raises(ValueError):
        utils.to_bytes32("0x" + "00" * 32)


def test_resource_id_is_stable():
    assert utils.resource_id("device-1") == utils.resource_id("device-1")
    assert utils.resource_id("device-1") != utils.resource_id("device-2")


def test_service_identities_exist_in_config():
    assert {"CORRELATOR", "RECOVERY_VERIFIER", "SECAUTH"} <= set(DOMAINS)


def test_error_types():
    assert issubclass(GatewayRevert, GatewayError)
    assert issubclass(TransactionTimeout, TimeoutError)
    assert "Reveal phase not ended" in str(GatewayRevert("Reveal phase not ended", "finalizeVoting"))
