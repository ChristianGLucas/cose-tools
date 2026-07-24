from pycose.headers import Algorithm as _ALGORITHM_HEADER
from pycose.messages import Mac0Message

from gen.messages_pb2 import VerifyMac0Request, VerifyResult
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, decode_tagged, symmetric_key


def verify_mac0(ax: AxiomContext, input: VerifyMac0Request) -> VerifyResult:
    """Cryptographically verify a COSE_Mac0 message's authentication tag
    against a CALLER-SUPPLIED symmetric key (raw bytes; never stored). A
    well-formed message with a wrong key or a tampered payload/header
    returns valid:false with error left empty — error is reserved for input
    this package could not process at all (malformed CBOR or an
    unrecognized/unsupported algorithm). Returns the verified payload only
    when valid is true.
    """
    try:
        key = symmetric_key(input.key)
        msg = decode_tagged(input.cose_mac0, Mac0Message)
        alg = msg.get_attr(_ALGORITHM_HEADER, None)
        alg_name = getattr(alg, "fullname", "") if alg is not None else ""
        msg.key = key

        detached = input.detached_payload if input.HasField("detached_payload") else None
        if detached is not None and msg.payload is not None:
            return VerifyResult(valid=False, error="detached_payload was supplied but the message already carries an embedded payload", alg=alg_name)
        if detached is None and msg.payload is None:
            return VerifyResult(valid=False, error="message payload is detached (CBOR null) — detached_payload is required", alg=alg_name)
        if detached is not None:
            msg.payload = detached

        try:
            valid = bool(msg.verify_tag())
        except Exception:
            valid = False

        if valid:
            return VerifyResult(valid=True, payload=msg.payload, alg=alg_name)
        return VerifyResult(valid=False, alg=alg_name)
    except CoseToolsError as e:
        return VerifyResult(valid=False, error=str(e))
    except Exception as e:
        return VerifyResult(valid=False, error=f"internal error: {e}")
