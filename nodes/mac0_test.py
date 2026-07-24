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
import hashlib
import hmac as stdlib_hmac
import os

import cbor2

from gen.messages_pb2 import Mac0Request, CoseResult
from nodes.mac0 import mac0
from nodes._test_fixtures import mac_structure_0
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


def test_mac0_produces_independently_verifiable_tag():
    """Independent oracle: recompute HMAC-SHA256 with the Python stdlib
    `hmac` module over a hand-built RFC 9052 §6.3 MAC_structure — a code
    path that does not go through pycose's own compute_tag/verify_tag."""
    ax = _TestContext()
    key = os.urandom(32)
    payload = b"hello cose-tools"

    result = mac0(ax, Mac0Request(payload=payload, key=key, alg="HMAC_256", kid=b"k1"))
    assert isinstance(result, CoseResult)
    assert result.error == ""
    assert len(result.data) > 0

    tag_obj = cbor2.loads(result.data)
    assert tag_obj.tag == 17
    protected_bytes, unprotected, out_payload, tag = tag_obj.value
    assert out_payload == payload
    assert cbor2.loads(protected_bytes) == {1: 5, 4: b"k1"}  # alg=HMAC_256(5), kid="k1"

    to_mac = mac_structure_0(protected_bytes, b"", payload)
    expected_tag = stdlib_hmac.new(key, to_mac, hashlib.sha256).digest()
    assert stdlib_hmac.compare_digest(tag, expected_tag)


def test_mac0_deterministic_given_same_inputs():
    ax = _TestContext()
    key = os.urandom(32)
    r1 = mac0(ax, Mac0Request(payload=b"x", key=key, alg="HMAC_256"))
    r2 = mac0(ax, Mac0Request(payload=b"x", key=key, alg="HMAC_256"))
    assert r1.data == r2.data


def test_mac0_missing_alg_is_structured_error():
    ax = _TestContext()
    result = mac0(ax, Mac0Request(payload=b"x", key=os.urandom(32), alg=""))
    assert result.error != ""
    assert result.data == b""


def test_mac0_wrong_length_key_is_structured_error():
    ax = _TestContext()
    result = mac0(ax, Mac0Request(payload=b"x", key=b"short", alg="HMAC_256"))
    assert result.error != ""
    assert result.data == b""
