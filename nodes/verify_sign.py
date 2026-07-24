from pycose.headers import Algorithm as _ALGORITHM_HEADER, KID as _KID_HEADER
from pycose.messages import SignMessage

from gen.messages_pb2 import VerifySignRequest, VerifySignResult, SignerResult
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, decode_tagged, load_public_key


def verify_sign(ax: AxiomContext, input: VerifySignRequest) -> VerifySignResult:
    """Cryptographically verify a multi-signer COSE_Sign message against a
    list of CALLER-SUPPLIED candidate public keys (PEM; never stored): each
    signer is checked against every supplied key compatible with its
    declared algorithm, and verifies if any of them validates its signature.
    Returns a per-signer valid/invalid outcome plus all_valid (true iff
    every signer verified against at least one supplied key). error is
    reserved for input this package could not process at all (malformed
    CBOR or an unsupported message shape) — a signer whose signature simply
    does not verify is reported via that signer's valid:false, not error.
    """
    try:
        if not input.public_keys_pem:
            raise CoseToolsError("public_keys_pem must contain at least one key")
        keys = [load_public_key(pem) for pem in input.public_keys_pem]

        msg = decode_tagged(input.cose_sign, SignMessage)
        if msg.payload is None:
            raise CoseToolsError("message payload is detached (CBOR null) — VerifySign requires an embedded payload")

        result = VerifySignResult(payload=msg.payload)
        all_valid = bool(msg.signers)

        for signer in msg.signers:
            alg_name = _attr_fullname(signer, _ALGORITHM_HEADER)
            kid = _attr_bytes(signer, _KID_HEADER)

            valid = False
            for key in keys:
                signer.key = key
                try:
                    if bool(signer.verify_signature()):
                        valid = True
                        break
                except Exception:
                    continue  # this key didn't validate this signer — try the next one

            note = "" if valid else "no supplied key validated this signer's signature"
            result.signers.append(SignerResult(kid=kid, alg=alg_name, valid=valid, note=note))
            if not valid:
                all_valid = False

        result.all_valid = all_valid
        return result
    except CoseToolsError as e:
        return VerifySignResult(error=str(e))
    except Exception as e:
        return VerifySignResult(error=f"internal error: {e}")


def _attr_fullname(msg, header_cls) -> str:
    try:
        attr = msg.get_attr(header_cls, None)
    except Exception:
        return ""
    return getattr(attr, "fullname", "") if attr is not None else ""


def _attr_bytes(msg, header_cls) -> bytes:
    try:
        attr = msg.get_attr(header_cls, None)
    except Exception:
        return b""
    return attr if isinstance(attr, bytes) else b""
