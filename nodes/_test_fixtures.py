"""Shared test fixtures: official RFC 9052/8152 COSE test vectors (from
github.com/cose-wg/Examples, the IETF COSE working group's own test-vector
repository) plus small helpers to build PEM keys from raw EC2 components and
to hand-compute the RFC 9052 Sig_structure/Mac_structure/Enc_structure
independently of pycose (using `cryptography`/stdlib `hmac` directly) — these
are the independent oracles the construct-node tests verify against, so a
bug in pycose's own verify/decrypt path can't hide a bug in this package.
"""
import binascii

import cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization


def h(hexstr: str) -> bytes:
    return binascii.unhexlify(hexstr)


# --- RFC 9052 sign1-tests/sign-pass-01.json ("Redo protected"), ES256 ------
SIGN1_VECTOR_CBOR = h(
    "D28441A0A201260442313154546869732069732074686520636F6E74656E742E584087DB0D2E5571843B78AC33ECB2830DF7B6E0A4D5B7376DE336B23C591C90C425317E56127FBE04370097CE347087B233BF722B64072BEB4486BDA4031D27244F"
)
SIGN1_VECTOR_PLAINTEXT = b"This is the content."
SIGN1_VECTOR_X = h("bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff")
SIGN1_VECTOR_Y = h("20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e")
SIGN1_VECTOR_D = h("57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3")

# --- RFC 9052 sign-tests/ecdsa-01.json ("ECDSA-01: ECDSA - P-256"), --------
# --- COSE_Sign, single signer, same P-256 key as the Sign1 vector above ----
# (note: sign-tests/sign-pass-01.json was NOT used here — independently
# cross-checked and found internally inconsistent: its wire protected-header
# bytes (h'A0') don't match the bytes actually folded into its own
# ToBeSign_hex/signature (h''), so no correct implementation verifies it.
# ecdsa-01.json's wire bytes and ToBeSign_hex agree and were independently
# confirmed to verify.)
SIGN_VECTOR_CBOR = h(
    "D8628443A10300A054546869732069732074686520636F6E74656E742E818343A10126A1044231315840D71C05DB52C9CE7F1BF5AAC01334BBEACAC1D86A2303E6EEAA89266F45C01ED602CA649EAF790D8BC99D2458457CA6A872061940E7AFBE48E289DFAC146AE258"
)
SIGN_VECTOR_PLAINTEXT = b"This is the content."

# --- RFC 8152 mac0-tests/HMac-01.json, HS256 (HMAC_256_256) ----------------
MAC0_VECTOR_CBOR = h(
    "D18443A10105A054546869732069732074686520636F6E74656E742E5820A1A848D3471F9D61EE49018D244C824772F223AD4F935293F1789FC3A08D8C58"
)
MAC0_VECTOR_PLAINTEXT = b"This is the content."
MAC0_VECTOR_KEY = h("849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188")

# --- RFC 8152 aes-gcm-examples/aes-gcm-enc-01.json, A128GCM -----------------
ENCRYPT0_VECTOR_CBOR = h(
    "D08343A10101A1054C02D1F7E6F26C43D4868D87CE582460973A94BB2898009EE52ECFD9AB1DD25867374B162E2C03568B41F57C3CC16F9166250A"
)
ENCRYPT0_VECTOR_PLAINTEXT = b"This is the content."
ENCRYPT0_VECTOR_KEY = h("849b57219dae48de646d07dbb533566e")


def ec2_to_pem(x: bytes, y: bytes, d: bytes = None):
    """Build (private_pem, public_pem) SPKI/PKCS8 PEM strings from raw P-256
    EC2 components, via the `cryptography` library (independent of pycose's
    own key-construction path)."""
    pub_numbers = ec.EllipticCurvePublicNumbers(
        x=int.from_bytes(x, "big"), y=int.from_bytes(y, "big"), curve=ec.SECP256R1()
    )
    public_pem = pub_numbers.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    private_pem = None
    if d is not None:
        priv_numbers = ec.EllipticCurvePrivateNumbers(
            private_value=int.from_bytes(d, "big"), public_numbers=pub_numbers
        )
        private_pem = priv_numbers.private_key().private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii")

    return private_pem, public_pem


def sig_structure_1(body_protected: bytes, external_aad: bytes, payload: bytes) -> bytes:
    """RFC 9052 §4.4 Sig_structure for COSE_Sign1, hand-built with cbor2
    directly — independent of pycose's own `_create_sig_structure`."""
    return cbor2.dumps(["Signature1", body_protected, external_aad, payload])


def mac_structure_0(protected: bytes, external_aad: bytes, payload: bytes) -> bytes:
    """RFC 9052 §6.3 MAC_structure for COSE_Mac0, hand-built with cbor2
    directly — independent of pycose's own `_mac_structure`."""
    return cbor2.dumps(["MAC0", protected, external_aad, payload])


def enc_structure_0(protected: bytes, external_aad: bytes) -> bytes:
    """RFC 9052 §5.3 Enc_structure for COSE_Encrypt0, hand-built with cbor2
    directly — independent of pycose's own `_enc_structure`."""
    return cbor2.dumps(["Encrypt0", protected, external_aad])
