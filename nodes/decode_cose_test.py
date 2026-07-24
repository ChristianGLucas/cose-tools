# TESTS — delete this block when done ────────────────────────────────────────
# Tests are required to publish this package. The publish pipeline runs your
# tests as a quality gate — a package will not be published if tests fail or
# do not meet the minimum requirements.
#
# Requirements checked before publishing:
#   - At least one test per node
#   - All tests must pass
#   - Output fields must be meaningfully asserted — not just type-checked
#
# The generated test below is a starting point. Replace the TODO comment with
# real assertions that verify your node returns correct data for known inputs.
# Think: given a specific input, what should the output fields contain?
#
# Run your tests locally at any time:
#   axiom test
import cbor2

from gen.messages_pb2 import CoseInput, DecodeCoseResult
from nodes.decode_cose import decode_cose
from nodes._test_fixtures import (
    SIGN1_VECTOR_CBOR, SIGN1_VECTOR_PLAINTEXT,
    MAC0_VECTOR_CBOR, MAC0_VECTOR_PLAINTEXT,
    ENCRYPT0_VECTOR_CBOR, ENCRYPT0_VECTOR_PLAINTEXT,
)
from gen.axiom_context import SecretStatus


class _TestContext:
    """Minimal AxiomContext implementation for unit tests.

    Override secrets_map with a dict to supply specific secrets your node
    requires, e.g. _TestContext(secrets_map={"OPENAI_KEY": "sk-test"}).
    To exercise a revoked secret (ADR-156), pass its name in revoked_names.
    """

    class _Logger:
        def debug(self, msg: str, **attrs) -> None: pass
        def info(self, msg: str, **attrs) -> None: pass
        def warn(self, msg: str, **attrs) -> None: pass
        def error(self, msg: str, **attrs) -> None: pass

    class _Secrets:
        def __init__(self, m: dict, revoked: set) -> None:
            self._m = m or {}
            self._revoked = revoked or set()
        def get(self, name: str):
            v = self._m.get(name)
            return (v, True) if v is not None else ("", False)
        def status(self, name: str) -> SecretStatus:
            if name in self._m:
                return SecretStatus.AVAILABLE
            if name in self._revoked:
                return SecretStatus.REVOKED
            return SecretStatus.UNSET

    def __init__(self, secrets_map: dict | None = None, revoked_names: set | None = None) -> None:
        self.log = self._Logger()
        self.secrets = self._Secrets(secrets_map or {}, revoked_names)
        self.execution_id = "test-execution-id"
        self.flow_id = "test-flow-id"
        self.tenant_id = "test-tenant-id"


def test_decode_cose_sign1_rfc_vector():
    """Independent oracle: the official RFC 9052 sign1-tests/sign-pass-01
    vector. Its protected header is deliberately empty and alg/kid sit in
    the unprotected bucket — a real, spec-legal shape."""
    ax = _TestContext()
    result = decode_cose(ax, CoseInput(data=SIGN1_VECTOR_CBOR))
    assert result.ok is True
    assert result.error == ""
    assert result.cose_type == "Sign1"
    assert result.protected.params_json == "{}"
    assert result.unprotected.alg == "ES256"
    assert result.unprotected.kid == b"11"
    assert result.payload == SIGN1_VECTOR_PLAINTEXT
    assert result.payload_detached is False
    assert len(result.signature) == 64  # P-256 ECDSA signature (r||s, 32 bytes each)


def test_decode_cose_mac0_rfc_vector():
    ax = _TestContext()
    result = decode_cose(ax, CoseInput(data=MAC0_VECTOR_CBOR))
    assert result.ok is True
    assert result.cose_type == "Mac0"
    assert result.protected.alg == "HMAC_256"
    assert result.unprotected.params_json == "{}"
    assert result.payload == MAC0_VECTOR_PLAINTEXT
    assert len(result.mac_tag) == 32  # HMAC-SHA256 output


def test_decode_cose_encrypt0_rfc_vector():
    ax = _TestContext()
    result = decode_cose(ax, CoseInput(data=ENCRYPT0_VECTOR_CBOR))
    assert result.ok is True
    assert result.cose_type == "Encrypt0"
    assert result.protected.alg == "A128GCM"
    assert result.unprotected.iv == bytes.fromhex("02D1F7E6F26C43D4868D87CE")
    assert result.payload_detached is False
    # ciphertext = plaintext length + 16-byte GCM auth tag
    assert len(result.ciphertext) == len(ENCRYPT0_VECTOR_PLAINTEXT) + 16


def test_decode_cose_params_json_convention():
    """Verify the three specific params_json claims made in messages.proto:
    an integer map key renders as its decimal string; a byte-string value
    as {"$bytes": base64}; any other CBOR tag as {"$tag": N, "$value": ...}.
    """
    ax = _TestContext()
    # protected = {1: -7 (alg ES256), 4: b'k'} ; unprotected has a nested tag
    # (an arbitrary, non-IANA-registered tag number so cbor2 doesn't apply a
    # built-in semantic decoder to it) wrapping a byte string, to exercise
    # both escapes.
    protected_bytes = cbor2.dumps({1: -7, 4: b"k"})
    unprotected = {6: cbor2.CBORTag(1234567, b"\x01\x02")}
    msg = cbor2.dumps(cbor2.CBORTag(18, [protected_bytes, unprotected, b"hi", b"\x00" * 64]))
    result = decode_cose(ax, CoseInput(data=msg))
    assert result.ok is True
    assert '"1":-7' in result.protected.params_json
    assert '"4":{"$bytes":"' in result.protected.params_json
    assert '"6":{"$tag":1234567,"$value":{"$bytes":"AQI="}}' in result.unprotected.params_json


def test_decode_cose_params_json_bytes_and_bool_map_keys():
    """params_json's key-normalization rule also applies to non-integer,
    non-string map keys: a byte-string key and a bool key must render
    without crashing, using the documented $bytes-prefixed / true/false
    forms rather than raising on an un-hashable-as-JSON key."""
    ax = _TestContext()
    unprotected = {b"\x01\x02": "byte-keyed-value", True: -100}
    msg = cbor2.dumps(cbor2.CBORTag(18, [b"", unprotected, b"hi", b"\x00" * 64]))
    result = decode_cose(ax, CoseInput(data=msg))
    assert result.ok is True
    assert '"$bytes:AQI=":"byte-keyed-value"' in result.unprotected.params_json
    assert '"true":-100' in result.unprotected.params_json


def test_decode_cose_malformed_input_is_structured_error():
    ax = _TestContext()
    # Deliberately truncated CBOR: a byte-string header (0x58) claiming 100
    # bytes of content with none present — a genuine well-formedness failure.
    result = decode_cose(ax, CoseInput(data=b"\x58\x64\x01\x02"))
    assert result.ok is False
    assert result.error != ""
    assert "well-formed" in result.error


def test_decode_cose_not_an_array_is_structured_error():
    ax = _TestContext()
    result = decode_cose(ax, CoseInput(data=cbor2.dumps("just a string")))
    assert result.ok is False
    assert "expected a CBOR array" in result.error


def test_decode_cose_untagged_4elem_rejected_as_ambiguous():
    """An untagged 4-element array collides with Sign1/Mac0/Sign — must be
    rejected rather than guessed at, matching cbor-tools' InspectCose."""
    ax = _TestContext()
    untagged = cbor2.dumps([b"", {}, b"payload", b"\x00" * 8])
    result = decode_cose(ax, CoseInput(data=untagged))
    assert result.ok is False
    assert "ambiguous" in result.error


def test_decode_cose_unrecognized_tag_is_structured_error():
    ax = _TestContext()
    msg = cbor2.dumps(cbor2.CBORTag(999, [b"", {}, b"x"]))
    result = decode_cose(ax, CoseInput(data=msg))
    assert result.ok is False
    assert "not a recognized COSE message" in result.error
