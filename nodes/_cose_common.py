"""Shared decode/key/header helpers for every node in this package.

Wraps pycose (BSD-3-Clause, https://github.com/TimothyClaeys/pycose) for
every actual cryptographic operation (signature/MAC/AEAD algorithms, PEM key
parsing) and cbor2 (MIT — pycose's own CBOR dependency) directly for
DecodeCose's structural walk. This module supplies only: the header-typing
(which registered COSE header parameters get a typed CoseHeaders field), the
CBOR<->JSON escape-hatch convention for params_json (matching
christiangeorgelucas/cbor-tools' own convention), and the array-shape/tag
dispatch that identifies which of the six COSE message types a blob is. None
of the CBOR framing or cryptographic algorithm logic is reimplemented here —
that is 100% pycose/cbor2.
"""
import base64
import json
from typing import Any, Optional

import cbor2
from pycose.algorithms import CoseAlgorithm
from pycose.keys.cosekey import CoseKey
from pycose.keys.symmetric import SymmetricKey

from gen.messages_pb2 import CoseHeaders


class CoseToolsError(Exception):
    """Raised for input this package could not process at all: malformed
    CBOR/COSE framing, an unrecognized message shape, an unsupported
    algorithm, or key material that fails to parse. Every node catches this
    (and any other unexpected exception) and returns a structured error —
    never lets it propagate as a crash. Never raised for a well-formed
    message that is simply cryptographically invalid — that is `valid:
    false`, not an error; see each node's own module docstring."""


# --- CBOR <-> JSON escape-hatch convention (params_json) -------------------
# Mirrors christiangeorgelucas/cbor-tools' convention: a byte-string value
# becomes {"$bytes": base64}; any CBOR tag cbor2 itself doesn't resolve
# becomes {"$tag": N, "$value": ...}; a non-text-string map key renders as
# its JSON text form (an integer key as its decimal string) so every
# parameter in a header bucket round-trips into inspectable JSON.

def _cbor_json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"$bytes": base64.b64encode(value).decode("ascii")}
    if isinstance(value, cbor2.CBORTag):
        return {"$tag": value.tag, "$value": _cbor_json_value(value.value)}
    if isinstance(value, dict):
        return {_cbor_json_key(k): _cbor_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_cbor_json_value(v) for v in value]
    return value


def _cbor_json_key(key: Any) -> str:
    if isinstance(key, str):
        return key
    if isinstance(key, bool):
        return "true" if key else "false"
    if isinstance(key, int):
        return str(key)
    if isinstance(key, bytes):
        return "$bytes:" + base64.b64encode(key).decode("ascii")
    return str(key)


def header_bucket_to_json(bucket: Optional[dict]) -> str:
    """Render a decoded CBOR header map (as produced by cbor2.loads — plain
    dict with int/str/bytes keys) as this package's JSON convention text.
    "{}" for None/empty."""
    if not bucket:
        return "{}"
    return json.dumps(_cbor_json_value(bucket), separators=(",", ":"), sort_keys=True)


# --- Typed header decode ----------------------------------------------------

def decode_header_bucket(raw_bucket: Optional[dict]) -> CoseHeaders:
    """Build a typed CoseHeaders message from a raw decoded header dict
    (int/str labels -> raw CBOR-decoded values, as produced by cbor2)."""
    out = CoseHeaders()
    bucket = raw_bucket or {}

    alg_val = bucket.get(1)
    if alg_val is not None:
        try:
            alg_cls = CoseAlgorithm.from_id(alg_val, allow_unknown_attributes=True)
            fullname = getattr(alg_cls, "fullname", None)
            if isinstance(fullname, str):
                out.alg = fullname
        except Exception:
            pass  # unrecognized/malformed alg id — left untyped, still in params_json

    kid_val = bucket.get(4)
    if isinstance(kid_val, bytes):
        out.kid = kid_val

    iv_val = bucket.get(5)
    if not isinstance(iv_val, bytes):
        iv_val = bucket.get(6)  # PARTIAL_IV, when no full IV is present
    if isinstance(iv_val, bytes):
        out.iv = iv_val

    ct_val = bucket.get(3)
    if isinstance(ct_val, str):
        out.content_type = ct_val
    elif isinstance(ct_val, int) and not isinstance(ct_val, bool):
        out.content_type = str(ct_val)

    crit_val = bucket.get(2)
    if isinstance(crit_val, list):
        out.crit.extend(v for v in crit_val if isinstance(v, int) and not isinstance(v, bool))

    out.params_json = header_bucket_to_json(bucket)
    return out


# --- Structural decode (DecodeCose) -----------------------------------------

_TAG_TYPES = {18: "Sign1", 17: "Mac0", 16: "Encrypt0", 98: "Sign", 97: "Mac", 96: "Encrypt"}
_WANT_LEN = {"Sign1": 4, "Mac0": 4, "Encrypt0": 3, "Sign": 4, "Mac": 5, "Encrypt": 4}


def parse_cose_structure(data: bytes) -> dict:
    """Structurally decode any single-layer COSE message (RFC 9052) into a
    plain dict, without any cryptographic verification. Raises
    CoseToolsError on malformed input or an unrecognized message shape."""
    try:
        obj = cbor2.loads(data)
    except Exception as e:
        raise CoseToolsError(f"not well-formed CBOR: {e}")

    if isinstance(obj, cbor2.CBORTag):
        cose_type = _TAG_TYPES.get(obj.tag)
        if cose_type is None:
            raise CoseToolsError(
                f"not a recognized COSE message: tag {obj.tag} is not one of "
                "COSE_Sign1(18)/COSE_Mac0(17)/COSE_Encrypt0(16)/COSE_Sign(98)/"
                "COSE_Mac(97)/COSE_Encrypt(96)"
            )
        content = obj.value
    else:
        content = obj
        cose_type = None

    if not isinstance(content, list):
        raise CoseToolsError("not a recognized COSE message: expected a CBOR array")

    if cose_type is None:
        # Untagged: only a 3-element array is unambiguous (COSE_Encrypt0).
        # Any other length collides with more than one message shape, so we
        # ask for an explicit tag rather than guess — the same convention
        # christiangeorgelucas/cbor-tools' InspectCose uses.
        if len(content) == 3:
            cose_type = "Encrypt0"
        else:
            raise CoseToolsError(
                f"untagged COSE array with {len(content)} element(s) is ambiguous "
                "between message types — wrap it in the appropriate CBOR tag "
                "(18=Sign1, 17=Mac0, 16=Encrypt0, 98=Sign, 97=Mac, 96=Encrypt) "
                "to disambiguate"
            )

    want_len = _WANT_LEN[cose_type]
    if len(content) != want_len:
        raise CoseToolsError(f"COSE_{cose_type} must have {want_len} array elements, got {len(content)}")

    protected_raw = _decode_protected(content[0])
    unprotected_raw = content[1]
    if not isinstance(unprotected_raw, dict):
        raise CoseToolsError("unprotected header must be a CBOR map")

    result = {"cose_type": cose_type, "protected": protected_raw, "unprotected": unprotected_raw}

    if cose_type in ("Sign1", "Mac0", "Sign", "Mac"):
        payload, detached = _decode_bstr_or_nil(content[2], "payload")
        result["payload"] = payload
        result["payload_detached"] = detached
    else:  # Encrypt0, Encrypt
        ciphertext, detached = _decode_bstr_or_nil(content[2], "ciphertext")
        result["ciphertext"] = ciphertext
        result["payload_detached"] = detached

    if cose_type == "Sign1":
        result["signature"] = _decode_bstr(content[3], "signature")
    elif cose_type == "Mac0":
        result["mac_tag"] = _decode_bstr(content[3], "authentication tag")
    elif cose_type == "Sign":
        result["signers"] = [_decode_signer(s) for s in _require_list(content[3], "signatures")]
    elif cose_type == "Mac":
        result["mac_tag"] = _decode_bstr(content[3], "authentication tag")
        result["recipients"] = [_decode_recipient(r) for r in _require_list(content[4], "recipients")]
    elif cose_type == "Encrypt":
        result["recipients"] = [_decode_recipient(r) for r in _require_list(content[3], "recipients")]

    return result


def _decode_protected(raw) -> dict:
    if not isinstance(raw, bytes):
        raise CoseToolsError("protected header must be a byte string (bstr .cbor header_map)")
    if len(raw) == 0:
        return {}
    try:
        decoded = cbor2.loads(raw)
    except Exception as e:
        raise CoseToolsError(f"protected header content is not well-formed CBOR: {e}")
    if not isinstance(decoded, dict):
        raise CoseToolsError("protected header content must be a CBOR map")
    return decoded


def _decode_bstr_or_nil(raw, label: str):
    if raw is None:
        return b"", True
    if isinstance(raw, bytes):
        return raw, False
    raise CoseToolsError(f"{label}: expected a byte string or null, got {type(raw).__name__}")


def _decode_bstr(raw, label: str) -> bytes:
    if not isinstance(raw, bytes):
        raise CoseToolsError(f"{label}: expected a byte string, got {type(raw).__name__}")
    return raw


def _require_list(raw, label: str) -> list:
    if not isinstance(raw, list):
        raise CoseToolsError(f"{label}: expected a CBOR array")
    return raw


def _decode_signer(raw) -> dict:
    if not isinstance(raw, list) or len(raw) < 3:
        raise CoseToolsError("signer entry must be a 3-element array [protected, unprotected, signature]")
    protected = _decode_protected(raw[0])
    unprotected = raw[1]
    if not isinstance(unprotected, dict):
        raise CoseToolsError("signer unprotected header must be a CBOR map")
    signature = _decode_bstr(raw[2], "signer signature")
    return {"protected": protected, "unprotected": unprotected, "signature": signature}


def _decode_recipient(raw) -> dict:
    if not isinstance(raw, list) or len(raw) < 3:
        raise CoseToolsError("recipient entry must be at least a 3-element array [protected, unprotected, encrypted_key]")
    protected = _decode_protected(raw[0])
    unprotected = raw[1]
    if not isinstance(unprotected, dict):
        raise CoseToolsError("recipient unprotected header must be a CBOR map")
    encrypted_key, _ = _decode_bstr_or_nil(raw[2], "recipient encrypted key")
    return {"protected": protected, "unprotected": unprotected, "encrypted_key": encrypted_key}


# --- Key loading -------------------------------------------------------------

def load_public_key(pem: str) -> CoseKey:
    if not pem or not pem.strip():
        raise CoseToolsError("public_key_pem is required")
    try:
        return CoseKey.from_pem_public_key(pem)
    except Exception as e:
        raise CoseToolsError(f"could not parse public key: {e}")


def load_private_key(pem: str) -> CoseKey:
    if not pem or not pem.strip():
        raise CoseToolsError("private_key_pem is required")
    try:
        return CoseKey.from_pem_private_key(pem)
    except Exception as e:
        raise CoseToolsError(f"could not parse private key: {e}")


def symmetric_key(raw: bytes) -> SymmetricKey:
    if not raw:
        raise CoseToolsError("key is required")
    try:
        return SymmetricKey(k=raw)
    except Exception as e:
        raise CoseToolsError(f"invalid symmetric key: {e}")


# --- Tagged-message decode for the crypto nodes ------------------------------

def decode_tagged(data: bytes, expected_cls) -> Any:
    """Decode `data` as a CBOR-tagged COSE message of exactly `expected_cls`'s
    type (e.g. Sign1Message). Raises CoseToolsError on anything else:
    untagged input, a mismatched/unrecognized tag, or malformed CBOR."""
    if not data:
        raise CoseToolsError("input COSE message is empty")
    try:
        return expected_cls.decode(data)
    except Exception as e:
        raise CoseToolsError(f"could not decode {expected_cls.__name__}: {e}")


def decode_tagged_or_untagged3(data: bytes, expected_cls, tag: int) -> Any:
    """Same as decode_tagged, but additionally accepts an UNTAGGED
    3-element-array message (unambiguous by shape — used for COSE_Encrypt0),
    which it wraps in `tag` before handing off to pycose. Mirrors
    christiangeorgelucas/cbor-tools' InspectCose untagged-Encrypt0
    convention."""
    if not data:
        raise CoseToolsError("input COSE message is empty")
    try:
        return expected_cls.decode(data)
    except Exception:
        pass  # fall through and try the untagged-3-element-array form below

    try:
        obj = cbor2.loads(data)
    except Exception as e:
        raise CoseToolsError(f"not well-formed CBOR: {e}")
    if isinstance(obj, cbor2.CBORTag) or not isinstance(obj, list) or len(obj) != 3:
        raise CoseToolsError(f"could not decode {expected_cls.__name__}: not a CBOR-tagged message and not an unambiguous untagged 3-element array")
    try:
        rewrapped = cbor2.dumps(cbor2.CBORTag(tag, obj))
        return expected_cls.decode(rewrapped)
    except Exception as e:
        raise CoseToolsError(f"could not decode {expected_cls.__name__}: {e}")
