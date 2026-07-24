import os

from pycose.messages import Enc0Message

from gen.messages_pb2 import Encrypt0Request, CoseResult
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, symmetric_key

# RFC 9053 fixes a 96-bit (12-byte) IV for every registered COSE AEAD
# algorithm (A128GCM/A192GCM/A256GCM); used when the caller leaves `iv` empty.
_DEFAULT_IV_LEN = 12


def encrypt0(ax: AxiomContext, input: Encrypt0Request) -> CoseResult:
    """AEAD-encrypt a new COSE_Encrypt0 message: given plaintext, a
    CALLER-SUPPLIED symmetric key (raw bytes, 16/24/32 bytes matching alg;
    never stored), and a REQUIRED explicit AEAD algorithm (e.g. "A128GCM",
    "A256GCM") — never inferred, so a caller cannot accidentally downgrade —
    produces CBOR-encoded, tag-16 COSE_Encrypt0 bytes. If `iv` is left empty
    a fresh random 12-byte nonce is generated and carried in the message's
    unprotected header (encryption is then intentionally non-deterministic —
    reusing an IV under the same AES-GCM key breaks its authentication
    guarantee); pass an explicit `iv` only under an external
    nonce-uniqueness scheme. Malformed input, an unrecognized algorithm, or
    a wrong-length key returns a structured error, never a crash.
    """
    try:
        if not input.alg:
            raise CoseToolsError("alg is required")
        key = symmetric_key(input.key)
        iv = bytes(input.iv) if input.iv else os.urandom(_DEFAULT_IV_LEN)

        phdr = {"ALG": input.alg}
        uhdr = {"IV": iv}
        if input.kid:
            phdr["KID"] = input.kid

        try:
            msg = Enc0Message(
                phdr=phdr,
                uhdr=uhdr,
                payload=input.plaintext,
                external_aad=input.external_aad or b"",
                key=key,
            )
            encoded = msg.encode(tag=True, encrypt=True)
        except CoseToolsError:
            raise
        except Exception as e:
            raise CoseToolsError(f"could not encrypt message: {e}")

        return CoseResult(data=encoded)
    except CoseToolsError as e:
        return CoseResult(error=str(e))
    except Exception as e:
        return CoseResult(error=f"internal error: {e}")
