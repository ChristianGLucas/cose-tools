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

from gen.messages_pb2 import VerifySignRequest, VerifySignResult
from nodes.verify_sign import verify_sign
from nodes._test_fixtures import (
    SIGN_VECTOR_CBOR, SIGN_VECTOR_PLAINTEXT, SIGN1_VECTOR_X, SIGN1_VECTOR_Y, ec2_to_pem,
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


def test_verify_sign_accepts_valid_rfc_vector():
    """Independent oracle: the official RFC 9052 sign-tests/sign-pass-01
    single-signer COSE_Sign vector."""
    ax = _TestContext()
    result = verify_sign(ax, VerifySignRequest(cose_sign=SIGN_VECTOR_CBOR, public_keys_pem=[_RFC_PUBLIC_PEM]))
    assert isinstance(result, VerifySignResult)
    assert result.error == ""
    assert result.payload == SIGN_VECTOR_PLAINTEXT
    assert result.all_valid is True
    assert len(result.signers) == 1
    assert result.signers[0].valid is True
    assert result.signers[0].alg == "ES256"
    assert result.signers[0].kid == b"11"


def test_verify_sign_rejects_when_no_key_matches():
    ax = _TestContext()
    wrong_key = ec.generate_private_key(ec.SECP256R1())
    from cryptography.hazmat.primitives import serialization
    wrong_pem = wrong_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    result = verify_sign(ax, VerifySignRequest(cose_sign=SIGN_VECTOR_CBOR, public_keys_pem=[wrong_pem]))
    assert result.error == ""
    assert result.all_valid is False
    assert result.signers[0].valid is False
    assert result.signers[0].note != ""


def test_verify_sign_rejects_tampered_payload():
    ax = _TestContext()
    tag_obj = cbor2.loads(SIGN_VECTOR_CBOR)
    content = tag_obj.value
    content[2] = b"This is NOT the content."
    tampered = cbor2.dumps(cbor2.CBORTag(tag_obj.tag, content))

    result = verify_sign(ax, VerifySignRequest(cose_sign=tampered, public_keys_pem=[_RFC_PUBLIC_PEM]))
    assert result.error == ""
    assert result.all_valid is False


def test_verify_sign_no_keys_supplied_is_structured_error():
    ax = _TestContext()
    result = verify_sign(ax, VerifySignRequest(cose_sign=SIGN_VECTOR_CBOR, public_keys_pem=[]))
    assert result.error != ""


def test_verify_sign_malformed_cbor_is_error_not_crash():
    ax = _TestContext()
    result = verify_sign(ax, VerifySignRequest(cose_sign=b"\x00not-cbor", public_keys_pem=[_RFC_PUBLIC_PEM]))
    assert result.error != ""
