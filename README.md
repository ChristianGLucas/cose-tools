# cose-tools

Cryptographic **COSE** (CBOR Object Signing and Encryption, [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), formerly RFC 8152) nodes for the [Axiom](https://axiomide.com) marketplace, published as `christiangeorgelucas/cose-tools`. Decode any COSE message (COSE_Sign1/Mac0/Encrypt0, and the multi-signer/multi-recipient COSE_Sign/Mac/Encrypt) into typed headers and content, cryptographically **verify** a COSE_Sign1 signature or multi-signer COSE_Sign signatures against a caller-supplied public key, verify a COSE_Mac0 authentication tag against a caller-supplied symmetric key, AEAD-**decrypt** a COSE_Encrypt0 message, and construct new **signed** (Sign1), **MACed** (Mac0), and **AEAD-encrypted** (Encrypt0) COSE messages.

Written in **Python**, wrapping [`pycose`](https://github.com/TimothyClaeys/pycose) (BSD-3-Clause) — the Python COSE implementation used by the [pyMDOC-CBOR](https://github.com/IdentityPython/pyMDOC-CBOR) ISO 18013-5 mobile-driving-license / EUDI-Wallet reference stack. Its full transitive dependency tree (`cryptography`, `cbor2`, `ecdsa`, `attrs`, `certvalidator`, `asn1crypto`, `oscrypto`, `cffi`, `pycparser`) was independently verified permissive (MIT / BSD-3-Clause / Apache-2.0-OR-BSD-3-Clause / MIT-0).

Complements [`christiangeorgelucas/cbor-tools`](https://github.com/ChristianGLucas/cbor-tools)' `InspectCose` node, which performs a **structural-only** decode of single-signer COSE messages — no cryptographic verification, no key material. This package is the crypto-verify/sign superset: it rejects a wrong key, a tampered payload, and an algorithm-confusion downgrade, and every key is supplied fresh by the caller on each call — nothing is ever generated, cached, or stored.

Every node is a pure, single-input to single-output transform; malformed input returns a structured error, never a crash. A well-formed message that is simply **cryptographically invalid** (wrong key, tampered payload/signature/tag/ciphertext) returns `valid: false` with `error` left empty — `error` is reserved for input the package could not process at all.

## Use it from your agent or app

Every node in this package is a **live, auto-scaling API endpoint** on the
[Axiom](https://axiomide.com) marketplace — call it from an AI agent or your own
code, with nothing to self-host.

**📦 See it on the marketplace:**
https://dev.axiomide.com/marketplace/christiangeorgelucas/cose-tools@0.1.0

**Hook it up to an AI agent (MCP).** Add Axiom's hosted MCP server to any MCP
client and every node becomes a typed tool your agent can call — search the
catalog, inspect a schema, and invoke it directly.

```bash
# Claude Code
claude mcp add --transport http axiom https://api.axiomide.com/mcp \
  --header "Authorization: Bearer $AXIOM_API_KEY"
```

Claude Desktop, Cursor, or any config-based client:

```json
{
  "mcpServers": {
    "axiom": {
      "type": "http",
      "url": "https://api.axiomide.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_AXIOM_API_KEY" }
    }
  }
}
```

**Call it from the CLI.**

```bash
axiom invoke christiangeorgelucas/cose-tools/VerifySign1 --input '{"coseSign1":"<base64 COSE_Sign1 bytes>","publicKeyPem":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"}'
```

**Call it over HTTP.**

```bash
curl -X POST https://api.axiomide.com/invocations/v1/nodes/christiangeorgelucas/cose-tools/0.1.0/VerifySign1 \
  -H "Authorization: Bearer $AXIOM_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"coseSign1":"<base64 COSE_Sign1 bytes>","publicKeyPem":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"}'
```

### Get started free

Install the CLI:

```bash
# macOS / Linux — Homebrew
brew install axiomide/tap/axiom

# macOS / Linux — install script
curl -fsSL https://raw.githubusercontent.com/AxiomIDE/axiom-releases/main/install.sh | sh
```

**Windows:** download the `windows/amd64` `.zip` from the
[releases page](https://github.com/AxiomIDE/axiom-releases/releases), unzip
it, and put `axiom.exe` on your `PATH`.

Then `axiom version` to verify, `axiom login` (GitHub or Google) to
authenticate, and create an API key under **Console → API Keys**. Docs and
sign-up at **[axiomide.com](https://axiomide.com)**.

## Nodes

| Node | Input → Output | What it does |
|---|---|---|
| `DecodeCose` | `CoseInput` → `DecodeCoseResult` | Structural + typed-header decode of any COSE message (Sign1/Mac0/Encrypt0/Sign/Mac/Encrypt). No verification. |
| `VerifySign1` | `VerifySign1Request` → `VerifyResult` | Verify a COSE_Sign1 signature against a caller-supplied EC/OKP/RSA public key (PEM). |
| `VerifyMac0` | `VerifyMac0Request` → `VerifyResult` | Verify a COSE_Mac0 authentication tag against a caller-supplied symmetric key. |
| `VerifySign` | `VerifySignRequest` → `VerifySignResult` | Verify each signer of a multi-signer COSE_Sign message against a list of candidate public keys. |
| `Sign1` | `Sign1Request` → `CoseResult` | Construct and sign a new COSE_Sign1 message (ES256/384/512, PS256/384/512, RS256/384/512, or EdDSA). |
| `Mac0` | `Mac0Request` → `CoseResult` | Construct a new COSE_Mac0 message (HMAC_256/384/512, or HMAC_256_64). |
| `Encrypt0` | `Encrypt0Request` → `CoseResult` | AEAD-encrypt a new COSE_Encrypt0 message (A128/192/256GCM). |
| `Decrypt0` | `Decrypt0Request` → `VerifyResult` | AEAD-decrypt and authenticate a COSE_Encrypt0 message. |

All key material (PEM for asymmetric keys, raw bytes for symmetric keys) is supplied by the caller on every call — this package never generates, stores, or remembers a key.

## What's out of scope (v0.1.0)

Constructing multi-signer/multi-recipient messages (`COSE_Sign`/`COSE_Mac`/`COSE_Encrypt`, as opposed to verifying an existing one) and key-wrap/ECDH-ES recipient algorithms are not exposed — real-world COSE usage (CWT, mDL/EUDI Wallet, EDHOC) is overwhelmingly the single-recipient Sign1/Mac0/Encrypt0 forms this package covers. Pure structural inspection with no verification is `christiangeorgelucas/cbor-tools`' `InspectCose`/`InspectStructure`.

## License

MIT © 2026 Christian George Lucas. Wraps `pycose` (BSD-3-Clause) and its dependency tree (all permissive). Built for the Axiom marketplace.
