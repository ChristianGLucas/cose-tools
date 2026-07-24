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
from cryptography.hazmat.primitives.asymmetric import ec

from gen.messages_pb2 import VerifySign1Request, VerifyResult
from nodes.verify_sign1 import verify_sign1
from nodes._cose_common import load_private_key
from nodes._test_fixtures import (
    SIGN1_VECTOR_CBOR, SIGN1_VECTOR_PLAINTEXT,
    SIGN1_VECTOR_X, SIGN1_VECTOR_Y, SIGN1_VECTOR_D,
    ec2_to_pem,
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


_, _RFC_PUBLIC_PEM = ec2_to_pem(SIGN1_VECTOR_X, SIGN1_VECTOR_Y)


def test_verify_sign1_accepts_valid_rfc_vector():
    """Independent oracle: the official RFC 9052 sign1-tests/sign-pass-01
    vector — a real ECDSA/P-256 signature computed outside this codebase.
    """
    ax = _TestContext()
    result = verify_sign1(ax, VerifySign1Request(
        cose_sign1=SIGN1_VECTOR_CBOR, public_key_pem=_RFC_PUBLIC_PEM,
    ))
    assert isinstance(result, VerifyResult)
    assert result.error == ""
    assert result.valid is True
    assert result.payload == SIGN1_VECTOR_PLAINTEXT
    assert result.alg == "ES256"


def test_verify_sign1_rejects_tampered_payload():
    """CRITICAL security property: a signature computed over the original
    payload must NOT verify against a different payload."""
    ax = _TestContext()
    tag, content = cbor2.loads(SIGN1_VECTOR_CBOR).tag, cbor2.loads(SIGN1_VECTOR_CBOR).value
    content[2] = b"This is NOT the content."  # tamper with the payload only
    tampered = cbor2.dumps(cbor2.CBORTag(tag, content))

    result = verify_sign1(ax, VerifySign1Request(cose_sign1=tampered, public_key_pem=_RFC_PUBLIC_PEM))
    assert result.error == ""
    assert result.valid is False
    assert result.payload == b""


def test_verify_sign1_rejects_tampered_signature():
    ax = _TestContext()
    tag, content = cbor2.loads(SIGN1_VECTOR_CBOR).tag, cbor2.loads(SIGN1_VECTOR_CBOR).value
    sig = bytearray(content[3])
    sig[0] ^= 0xFF  # flip a bit in the signature itself
    content[3] = bytes(sig)
    tampered = cbor2.dumps(cbor2.CBORTag(tag, content))

    result = verify_sign1(ax, VerifySign1Request(cose_sign1=tampered, public_key_pem=_RFC_PUBLIC_PEM))
    assert result.error == ""
    assert result.valid is False


def test_verify_sign1_rejects_wrong_key():
    """CRITICAL security property: a signature must NOT verify against a
    different (but structurally valid) EC public key."""
    ax = _TestContext()
    wrong_key = ec.generate_private_key(ec.SECP256R1())
    from cryptography.hazmat.primitives import serialization
    wrong_pem = wrong_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    result = verify_sign1(ax, VerifySign1Request(cose_sign1=SIGN1_VECTOR_CBOR, public_key_pem=wrong_pem))
    assert result.error == ""
    assert result.valid is False


def test_verify_sign1_malformed_cbor_is_error_not_crash():
    ax = _TestContext()
    result = verify_sign1(ax, VerifySign1Request(cose_sign1=b"\x00\x01\x02not-cbor", public_key_pem=_RFC_PUBLIC_PEM))
    assert result.valid is False
    assert result.error != ""


def test_verify_sign1_unparseable_key_is_error_not_crash():
    ax = _TestContext()
    result = verify_sign1(ax, VerifySign1Request(cose_sign1=SIGN1_VECTOR_CBOR, public_key_pem="not a pem key"))
    assert result.valid is False
    assert result.error != ""


def test_verify_sign1_untagged_input_is_error_not_crash():
    """Sign1 bytes without the CBOR tag are structurally ambiguous with
    Mac0 — must be a clean error, never a crash or a silent misinterpretation."""
    ax = _TestContext()
    content = cbor2.loads(SIGN1_VECTOR_CBOR).value
    untagged = cbor2.dumps(content)
    result = verify_sign1(ax, VerifySign1Request(cose_sign1=untagged, public_key_pem=_RFC_PUBLIC_PEM))
    assert result.valid is False
    assert result.error != ""


def test_verify_sign1_accepts_zero_length_detached_payload():
    """Regression test: `detached_payload` must use explicit field presence
    (`optional bytes` + HasField), not truthiness on the bytes value — a
    zero-length detached payload is a legitimate, real input (RFC 9052
    allows detached content of any length, including empty) and must be
    distinguishable from "detached_payload not supplied"."""
    from pycose.messages import Sign1Message
    from nodes._test_fixtures import ec2_to_pem as _e2p

    priv_pem, pub_pem = _e2p(SIGN1_VECTOR_X, SIGN1_VECTOR_Y, SIGN1_VECTOR_D)
    key = load_private_key(priv_pem)
    msg = Sign1Message(phdr={"ALG": "ES256"}, payload=None, key=key)
    detached_sig1 = msg.encode(tag=True, sign=True, detached_payload=b"")

    ax = _TestContext()
    result = verify_sign1(ax, VerifySign1Request(
        cose_sign1=detached_sig1, public_key_pem=pub_pem, detached_payload=b"",
    ))
    assert result.error == ""
    assert result.valid is True
    assert result.payload == b""
