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
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization

from gen.messages_pb2 import Sign1Request, CoseResult
from nodes.sign1 import sign1
from nodes._test_fixtures import sig_structure_1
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


def test_sign1_produces_independently_verifiable_es256_signature():
    """Independent oracle: verify the produced signature with
    `cryptography`'s own ECDSA primitive against a hand-built RFC 9052 §4.4
    Sig_structure — a code path that does not go through pycose's own
    verify_signature at all."""
    ax = _TestContext()
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    payload = b"hello cose-tools"

    result = sign1(ax, Sign1Request(payload=payload, private_key_pem=priv_pem, alg="ES256", kid=b"k1"))
    assert isinstance(result, CoseResult)
    assert result.error == ""
    assert len(result.data) > 0

    tag_obj = cbor2.loads(result.data)
    assert tag_obj.tag == 18
    protected_bytes, unprotected, out_payload, signature = tag_obj.value
    assert out_payload == payload
    assert len(signature) == 64  # P-256 raw r||s (COSE's fixed-length concatenation, not DER)
    assert cbor2.loads(protected_bytes) == {1: -7, 4: b"k1"}  # alg=ES256(-7), kid="k1"

    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    der_sig = encode_dss_signature(r, s)
    to_verify = sig_structure_1(protected_bytes, b"", payload)
    priv.public_key().verify(der_sig, to_verify, ec.ECDSA(hashes.SHA256()))  # raises InvalidSignature on failure


def test_sign1_produces_independently_verifiable_eddsa_signature():
    ax = _TestContext()
    priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    payload = b"hello eddsa"

    result = sign1(ax, Sign1Request(payload=payload, private_key_pem=priv_pem, alg="EDDSA"))
    assert result.error == ""
    tag_obj = cbor2.loads(result.data)
    protected_bytes, unprotected, out_payload, signature = tag_obj.value

    to_verify = sig_structure_1(protected_bytes, b"", payload)
    priv.public_key().verify(signature, to_verify)  # raises InvalidSignature on failure


def test_sign1_tampered_signature_fails_independent_verification():
    """The independent oracle itself must be sensitive to tampering —
    otherwise it isn't proving anything."""
    ax = _TestContext()
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    payload = b"hello cose-tools"
    result = sign1(ax, Sign1Request(payload=payload, private_key_pem=priv_pem, alg="ES256"))
    tag_obj = cbor2.loads(result.data)
    protected_bytes, unprotected, out_payload, signature = tag_obj.value

    r = int.from_bytes(signature[:32], "big")
    s = (int.from_bytes(signature[32:], "big") + 1) % (2**256)  # corrupt s
    der_sig = encode_dss_signature(r, s)
    to_verify = sig_structure_1(protected_bytes, b"", payload)
    try:
        priv.public_key().verify(der_sig, to_verify, ec.ECDSA(hashes.SHA256()))
        assert False, "expected InvalidSignature"
    except InvalidSignature:
        pass


def test_sign1_missing_alg_is_structured_error():
    ax = _TestContext()
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    result = sign1(ax, Sign1Request(payload=b"x", private_key_pem=priv_pem, alg=""))
    assert result.error != ""
    assert result.data == b""


def test_sign1_unparseable_key_is_structured_error():
    ax = _TestContext()
    result = sign1(ax, Sign1Request(payload=b"x", private_key_pem="not a pem", alg="ES256"))
    assert result.error != ""
    assert result.data == b""
