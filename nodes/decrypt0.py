from pycose.headers import Algorithm as _ALGORITHM_HEADER
from pycose.messages import Enc0Message

from gen.messages_pb2 import Decrypt0Request, VerifyResult
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, decode_tagged_or_untagged3, symmetric_key


def decrypt0(ax: AxiomContext, input: Decrypt0Request) -> VerifyResult:
    """AEAD-decrypt and authenticate a COSE_Encrypt0 message against a
    CALLER-SUPPLIED symmetric key (raw bytes; never stored). A well-formed
    message with a wrong key or tampered ciphertext/header returns
    valid:false with error left empty — error is reserved for input this
    package could not process at all (malformed CBOR or an unrecognized/
    unsupported algorithm). Returns the decrypted plaintext only when valid
    is true.
    """
    try:
        key = symmetric_key(input.key)
        msg = decode_tagged_or_untagged3(input.cose_encrypt0, Enc0Message, tag=16)
        alg = msg.get_attr(_ALGORITHM_HEADER, None)
        alg_name = getattr(alg, "fullname", "") if alg is not None else ""
        msg.key = key
        if input.external_aad:
            msg.external_aad = input.external_aad

        try:
            plaintext = msg.decrypt()
        except Exception:
            # A failed AEAD authentication (wrong key/tampered ciphertext) is
            # a normal, expected outcome here — never a crash or an "error".
            return VerifyResult(valid=False, alg=alg_name)

        return VerifyResult(valid=True, payload=plaintext, alg=alg_name)
    except CoseToolsError as e:
        return VerifyResult(valid=False, error=str(e))
    except Exception as e:
        return VerifyResult(valid=False, error=f"internal error: {e}")
