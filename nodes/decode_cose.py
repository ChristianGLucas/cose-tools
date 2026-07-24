from gen.messages_pb2 import CoseInput, DecodeCoseResult, CoseSigner, CoseRecipient
from gen.axiom_context import AxiomContext
from nodes._cose_common import CoseToolsError, decode_header_bucket, parse_cose_structure


def decode_cose(ax: AxiomContext, input: CoseInput) -> DecodeCoseResult:
    """Structurally decode any single-layer COSE message (RFC 9052) —
    COSE_Sign1, COSE_Mac0, COSE_Encrypt0, or the multi-signer/multi-recipient
    COSE_Sign, COSE_Mac, COSE_Encrypt — into its message type, typed
    protected/unprotected headers, payload/ciphertext, and (for the multi
    forms) one entry per signer or recipient. Performs NO cryptographic
    verification; pair with VerifySign1/VerifySign/VerifyMac0/Decrypt0 to
    authenticate what this reports. Malformed CBOR or an unrecognized
    message shape returns a structured error, never a crash.
    """
    try:
        parsed = parse_cose_structure(input.data)
    except CoseToolsError as e:
        return DecodeCoseResult(ok=False, error=str(e))
    except Exception as e:
        return DecodeCoseResult(ok=False, error=f"internal error: {e}")

    result = DecodeCoseResult(
        ok=True,
        cose_type=parsed["cose_type"],
        protected=decode_header_bucket(parsed["protected"]),
        unprotected=decode_header_bucket(parsed["unprotected"]),
        payload_detached=parsed["payload_detached"],
    )

    if "payload" in parsed:
        result.payload = parsed["payload"]
    if "ciphertext" in parsed:
        result.ciphertext = parsed["ciphertext"]
    if "signature" in parsed:
        result.signature = parsed["signature"]
    if "mac_tag" in parsed:
        result.mac_tag = parsed["mac_tag"]
    if "signers" in parsed:
        for s in parsed["signers"]:
            result.signers.append(CoseSigner(
                protected=decode_header_bucket(s["protected"]),
                unprotected=decode_header_bucket(s["unprotected"]),
                signature=s["signature"],
            ))
    if "recipients" in parsed:
        for r in parsed["recipients"]:
            result.recipients.append(CoseRecipient(
                protected=decode_header_bucket(r["protected"]),
                unprotected=decode_header_bucket(r["unprotected"]),
                encrypted_key=r["encrypted_key"],
            ))

    return result
