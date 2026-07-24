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

from gen.messages_pb2 import Decrypt0Request, VerifyResult
from nodes.decrypt0 import decrypt0
from nodes._test_fixtures import ENCRYPT0_VECTOR_CBOR, ENCRYPT0_VECTOR_PLAINTEXT, ENCRYPT0_VECTOR_KEY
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


def test_decrypt0_accepts_valid_rfc_vector():
    """Independent oracle: the official RFC 8152 aes-gcm-examples/
    aes-gcm-enc-01 vector."""
    ax = _TestContext()
    result = decrypt0(ax, Decrypt0Request(cose_encrypt0=ENCRYPT0_VECTOR_CBOR, key=ENCRYPT0_VECTOR_KEY))
    assert isinstance(result, VerifyResult)
    assert result.error == ""
    assert result.valid is True
    assert result.payload == ENCRYPT0_VECTOR_PLAINTEXT
    assert result.alg == "A128GCM"


def test_decrypt0_rejects_tampered_ciphertext():
    """CRITICAL security property: AES-GCM authentication must reject a
    flipped ciphertext byte (not just fail to decode it to garbage)."""
    ax = _TestContext()
    tag, content = cbor2.loads(ENCRYPT0_VECTOR_CBOR).tag, cbor2.loads(ENCRYPT0_VECTOR_CBOR).value
    ct = bytearray(content[2])
    ct[0] ^= 0xFF
    content[2] = bytes(ct)
    tampered = cbor2.dumps(cbor2.CBORTag(tag, content))

    result = decrypt0(ax, Decrypt0Request(cose_encrypt0=tampered, key=ENCRYPT0_VECTOR_KEY))
    assert result.error == ""
    assert result.valid is False
    assert result.payload == b""


def test_decrypt0_rejects_wrong_key():
    ax = _TestContext()
    wrong_key = bytes((b ^ 0xFF) for b in ENCRYPT0_VECTOR_KEY)
    result = decrypt0(ax, Decrypt0Request(cose_encrypt0=ENCRYPT0_VECTOR_CBOR, key=wrong_key))
    assert result.error == ""
    assert result.valid is False


def test_decrypt0_untagged_3elem_is_accepted():
    """An untagged 3-element array is unambiguously Encrypt0 (same
    convention as cbor-tools' InspectCose) — decrypt0 auto-wraps it."""
    ax = _TestContext()
    content = cbor2.loads(ENCRYPT0_VECTOR_CBOR).value
    untagged = cbor2.dumps(content)
    result = decrypt0(ax, Decrypt0Request(cose_encrypt0=untagged, key=ENCRYPT0_VECTOR_KEY))
    assert result.valid is True
    assert result.payload == ENCRYPT0_VECTOR_PLAINTEXT


def test_decrypt0_malformed_cbor_is_error_not_crash():
    ax = _TestContext()
    result = decrypt0(ax, Decrypt0Request(cose_encrypt0=b"\x00\x01not-cbor", key=ENCRYPT0_VECTOR_KEY))
    assert result.valid is False
    assert result.error != ""
