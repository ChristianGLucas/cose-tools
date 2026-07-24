from pycose.messages import Mac0Message

from gen.messages_pb2 import Mac0Request, CoseResult
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, symmetric_key


def mac0(ax: AxiomContext, input: Mac0Request) -> CoseResult:
    """Construct a new COSE_Mac0 message: given a payload, a CALLER-SUPPLIED
    symmetric key (raw bytes, 16/24/32 bytes matching alg; never stored),
    and a REQUIRED explicit HMAC algorithm (e.g. "HMAC_256") — never
    inferred, so a caller cannot accidentally downgrade — computes the
    authentication tag and produces CBOR-encoded, tag-17 COSE_Mac0 bytes.
    Malformed input, an unrecognized algorithm, or a wrong-length key
    returns a structured error, never a crash.
    """
    try:
        if not input.alg:
            raise CoseToolsError("alg is required")
        key = symmetric_key(input.key)

        phdr = {"ALG": input.alg}
        if input.kid:
            phdr["KID"] = input.kid

        try:
            msg = Mac0Message(
                phdr=phdr,
                payload=input.payload,
                external_aad=input.external_aad or b"",
                key=key,
            )
            encoded = msg.encode(tag=True, mac=True)
        except CoseToolsError:
            raise
        except Exception as e:
            raise CoseToolsError(f"could not compute MAC: {e}")

        return CoseResult(data=encoded)
    except CoseToolsError as e:
        return CoseResult(error=str(e))
    except Exception as e:
        return CoseResult(error=f"internal error: {e}")
