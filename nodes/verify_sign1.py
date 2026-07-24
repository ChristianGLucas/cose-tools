from pycose.headers import Algorithm as _ALGORITHM_HEADER
from pycose.messages import Sign1Message

from gen.messages_pb2 import VerifySign1Request, VerifyResult
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, decode_tagged, load_public_key


def verify_sign1(ax: AxiomContext, input: VerifySign1Request) -> VerifyResult:
    """Cryptographically verify a COSE_Sign1 message's signature against a
    CALLER-SUPPLIED public key (PEM SubjectPublicKeyInfo — EC, OKP, or RSA;
    never stored). A well-formed message with a wrong key, a tampered
    payload, or a tampered protected header returns valid:false with error
    left empty — error is reserved for input this package could not process
    at all (malformed CBOR, an unrecognized/unsupported algorithm, or key
    material that fails to parse). Returns the verified payload only when
    valid is true.
    """
    try:
        key = load_public_key(input.public_key_pem)
        msg = decode_tagged(input.cose_sign1, Sign1Message)
        alg = msg.get_attr(_ALGORITHM_HEADER, None)
        alg_name = getattr(alg, "fullname", "") if alg is not None else ""
        msg.key = key

        detached = input.detached_payload if input.HasField("detached_payload") else None
        if detached is not None and msg.payload is not None:
            return VerifyResult(valid=False, error="detached_payload was supplied but the message already carries an embedded payload", alg=alg_name)
        if detached is None and msg.payload is None:
            return VerifyResult(valid=False, error="message payload is detached (CBOR null) — detached_payload is required", alg=alg_name)

        try:
            valid = bool(msg.verify_signature(detached_payload=detached))
        except Exception:
            # A cryptographically-invalid signature/key/alg-mismatch is a
            # normal, expected outcome here — never a crash or an "error".
            valid = False

        if valid:
            return VerifyResult(valid=True, payload=(detached if detached is not None else msg.payload), alg=alg_name)
        return VerifyResult(valid=False, alg=alg_name)
    except CoseToolsError as e:
        return VerifyResult(valid=False, error=str(e))
    except Exception as e:
        return VerifyResult(valid=False, error=f"internal error: {e}")
