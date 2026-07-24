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

from gen.messages_pb2 import VerifyMac0Request, VerifyResult
from nodes.verify_mac0 import verify_mac0
from nodes._test_fixtures import MAC0_VECTOR_CBOR, MAC0_VECTOR_PLAINTEXT, MAC0_VECTOR_KEY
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


def test_verify_mac0_accepts_valid_rfc_vector():
    """Independent oracle: the official RFC 8152 mac0-tests/HMac-01 vector."""
    ax = _TestContext()
    result = verify_mac0(ax, VerifyMac0Request(cose_mac0=MAC0_VECTOR_CBOR, key=MAC0_VECTOR_KEY))
    assert isinstance(result, VerifyResult)
    assert result.error == ""
    assert result.valid is True
    assert result.payload == MAC0_VECTOR_PLAINTEXT
    assert result.alg == "HMAC_256"


def test_verify_mac0_rejects_tampered_payload():
    ax = _TestContext()
    tag, content = cbor2.loads(MAC0_VECTOR_CBOR).tag, cbor2.loads(MAC0_VECTOR_CBOR).value
    content[2] = b"This is NOT the content."
    tampered = cbor2.dumps(cbor2.CBORTag(tag, content))

    result = verify_mac0(ax, VerifyMac0Request(cose_mac0=tampered, key=MAC0_VECTOR_KEY))
    assert result.error == ""
    assert result.valid is False


def test_verify_mac0_rejects_tampered_tag():
    ax = _TestContext()
    tag, content = cbor2.loads(MAC0_VECTOR_CBOR).tag, cbor2.loads(MAC0_VECTOR_CBOR).value
    bad_tag = bytearray(content[3])
    bad_tag[0] ^= 0xFF
    content[3] = bytes(bad_tag)
    tampered = cbor2.dumps(cbor2.CBORTag(tag, content))

    result = verify_mac0(ax, VerifyMac0Request(cose_mac0=tampered, key=MAC0_VECTOR_KEY))
    assert result.error == ""
    assert result.valid is False


def test_verify_mac0_rejects_wrong_key():
    """CRITICAL security property: a MAC must NOT verify against a
    different (but correctly-sized) symmetric key."""
    ax = _TestContext()
    wrong_key = bytes((b ^ 0xFF) for b in MAC0_VECTOR_KEY)
    result = verify_mac0(ax, VerifyMac0Request(cose_mac0=MAC0_VECTOR_CBOR, key=wrong_key))
    assert result.error == ""
    assert result.valid is False


def test_verify_mac0_malformed_cbor_is_error_not_crash():
    ax = _TestContext()
    result = verify_mac0(ax, VerifyMac0Request(cose_mac0=b"\x00\x01not-cbor", key=MAC0_VECTOR_KEY))
    assert result.valid is False
    assert result.error != ""


def test_verify_mac0_wrong_length_key_is_error_not_crash():
    ax = _TestContext()
    result = verify_mac0(ax, VerifyMac0Request(cose_mac0=MAC0_VECTOR_CBOR, key=b"short"))
    assert result.valid is False
    assert result.error != ""


def test_verify_mac0_accepts_zero_length_detached_payload():
    """Regression test: `detached_payload` must use explicit field presence
    (`optional bytes` + HasField), not truthiness on the bytes value — see
    verify_sign1_test.py's identical regression test for the rationale."""
    from pycose.messages import Mac0Message
    from nodes._cose_common import symmetric_key

    key_bytes = MAC0_VECTOR_KEY
    key = symmetric_key(key_bytes)
    msg = Mac0Message(phdr={"ALG": "HMAC_256"}, payload=None, key=key)
    detached_mac0 = msg.encode(tag=True, mac=False)
    msg.payload = b""
    tag_bytes = msg.compute_tag()
    # Re-encode with the real tag now that compute_tag has populated it.
    msg.payload = None
    detached_mac0 = cbor2.dumps(cbor2.CBORTag(17, [msg.phdr_encoded, msg.uhdr_encoded, None, tag_bytes]))

    ax = _TestContext()
    result = verify_mac0(ax, VerifyMac0Request(cose_mac0=detached_mac0, key=key_bytes, detached_payload=b""))
    assert result.error == ""
    assert result.valid is True
    assert result.payload == b""
