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
import os

import cbor2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from gen.messages_pb2 import Encrypt0Request, CoseResult
from nodes.encrypt0 import encrypt0
from nodes._test_fixtures import enc_structure_0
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


def test_encrypt0_produces_independently_decryptable_ciphertext():
    """Independent oracle: decrypt with `cryptography`'s own AESGCM
    primitive using a hand-built RFC 9052 §5.3 Enc_structure as AAD — a
    code path that does not go through pycose's own decrypt() at all."""
    ax = _TestContext()
    key = os.urandom(16)
    plaintext = b"hello cose-tools"

    result = encrypt0(ax, Encrypt0Request(plaintext=plaintext, key=key, alg="A128GCM", kid=b"k1"))
    assert isinstance(result, CoseResult)
    assert result.error == ""
    assert len(result.data) > 0

    tag_obj = cbor2.loads(result.data)
    assert tag_obj.tag == 16
    protected_bytes, unprotected, ciphertext = tag_obj.value
    assert cbor2.loads(protected_bytes) == {1: 1, 4: b"k1"}  # alg=A128GCM(1), kid="k1"
    iv = unprotected[5]
    assert len(iv) == 12

    aad = enc_structure_0(protected_bytes, b"")
    recovered = AESGCM(key).decrypt(iv, ciphertext, aad)
    assert recovered == plaintext


def test_encrypt0_is_non_deterministic_with_random_iv():
    """Two calls with the same key/plaintext and no explicit iv must NOT
    produce the same ciphertext (a reused AES-GCM nonce breaks its
    authentication guarantee)."""
    ax = _TestContext()
    key = os.urandom(16)
    r1 = encrypt0(ax, Encrypt0Request(plaintext=b"x", key=key, alg="A128GCM"))
    r2 = encrypt0(ax, Encrypt0Request(plaintext=b"x", key=key, alg="A128GCM"))
    assert r1.data != r2.data


def test_encrypt0_honors_explicit_iv():
    ax = _TestContext()
    key = os.urandom(16)
    iv = os.urandom(12)
    result = encrypt0(ax, Encrypt0Request(plaintext=b"x", key=key, alg="A128GCM", iv=iv))
    unprotected = cbor2.loads(result.data).value[1]
    assert unprotected[5] == iv


def test_encrypt0_missing_alg_is_structured_error():
    ax = _TestContext()
    result = encrypt0(ax, Encrypt0Request(plaintext=b"x", key=os.urandom(16), alg=""))
    assert result.error != ""
    assert result.data == b""


def test_encrypt0_wrong_length_key_is_structured_error():
    ax = _TestContext()
    result = encrypt0(ax, Encrypt0Request(plaintext=b"x", key=b"short", alg="A128GCM"))
    assert result.error != ""
    assert result.data == b""
