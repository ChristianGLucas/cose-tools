from pycose.messages import Sign1Message

from gen.messages_pb2 import Sign1Request, CoseResult
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, load_private_key


def sign1(ax: AxiomContext, input: Sign1Request) -> CoseResult:
    """Construct and sign a new COSE_Sign1 message: given a payload, a
    CALLER-SUPPLIED private key (PEM PKCS#8 — EC, OKP, or RSA; never
    stored), and a REQUIRED explicit algorithm (e.g. "ES256", "EDDSA",
    "PS256" — never inferred from the key alone, so a caller cannot
    accidentally downgrade to a weaker algorithm the key also supports),
    produces CBOR-encoded, tag-18 COSE_Sign1 bytes with the given kid (if
    any) in the protected header. Malformed input, an unrecognized
    algorithm, or unparseable key material returns a structured error, never
    a crash.
    """
    try:
        if not input.alg:
            raise CoseToolsError("alg is required")
        key = load_private_key(input.private_key_pem)

        phdr = {"ALG": input.alg}
        if input.kid:
            phdr["KID"] = input.kid

        try:
            msg = Sign1Message(
                phdr=phdr,
                payload=input.payload,
                external_aad=input.external_aad or b"",
                key=key,
            )
            encoded = msg.encode(tag=True, sign=True)
        except CoseToolsError:
            raise
        except Exception as e:
            raise CoseToolsError(f"could not sign message: {e}")

        return CoseResult(data=encoded)
    except CoseToolsError as e:
        return CoseResult(error=str(e))
    except Exception as e:
        return CoseResult(error=f"internal error: {e}")
