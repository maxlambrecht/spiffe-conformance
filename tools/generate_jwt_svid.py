"""Generate vectors/jwt-svid.json.

Usage:
    python3 tools/generate_jwt_svid.py [OUT]

OUT defaults to the manifest in this repository. The output is reproducible:
keys are derived from fixed labels, claims are fixed, and ECDSA nonces are
deterministic (RFC 6979). CI regenerates the manifest with
cryptography==51.0.1 and fails if a byte differs.

The private keys are test keys that anyone can derive from this file. Never
trust them outside a test.

Each token differs from the conforming token (V-JSVID-001) only in what its
case tests, and in its signature where that covers the change. A published
input never changes: to test something else, add a case with a new number.
"""

import base64
import hashlib
import hmac
import json
import os
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "vectors", "jwt-svid.json")

SPEC = {
    "repository": "https://github.com/spiffe/spiffe",
    "commit": "14c9d4ff5094a8a6bd1613136bba3d4e46a799f7",
    "document": "standards/JWT-SVID.md",
    "document_blob": "79760dfd095668a5be606b71195dbeeea6a46261",
}


# Tokens

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
END_OF_9999 = 253402300799
START_OF_2020 = 1577836800
AUDIENCE = "reports"
HEADER = {"alg": "ES256", "kid": "key-1", "typ": "JWT"}
CLAIMS = {"sub": "spiffe://example.org/workload", "aud": [AUDIENCE], "exp": END_OF_9999}


def derive_key(label):
    digest = hashlib.sha512(b"spiffe-conformance test key: " + label).digest()
    return ec.derive_private_key(int.from_bytes(digest, "big") % (P256_ORDER - 1) + 1,
                                 ec.SECP256R1())


KEY, OTHER_KEY = derive_key(b"jwt-svid"), derive_key(b"jwt-svid other")


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def encode(obj):
    return base64url(json.dumps(obj, separators=(",", ":")).encode())


def jwk_set(public_key):
    numbers = public_key.public_numbers()
    return {"keys": [{
        "kty": "EC",
        "use": "jwt-svid",
        "kid": HEADER["kid"],
        "crv": "P-256",
        "x": base64url(numbers.x.to_bytes(32, "big")),
        "y": base64url(numbers.y.to_bytes(32, "big")),
    }]}


def ecdsa_der(data, key=KEY, digest=hashes.SHA256()):
    return key.sign(data, ec.ECDSA(digest, deterministic_signing=True))


def ecdsa(data, key=KEY, digest=hashes.SHA256()):
    """The signature as RFC 7518 section 3.4 encodes it for P-256: R, then S."""
    r, s = utils.decode_dss_signature(ecdsa_der(data, key, digest))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def hmac_with_public_key(data):
    pem = KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return hmac.new(pem, data, hashlib.sha256).digest()


def token(header=None, claims=None, without=(), sign=ecdsa, pad_payload=False):
    """The conforming token, except for the arguments given. header and claims
    add or replace members, and without names the members to leave out."""
    def members(base, changes):
        return {k: v for k, v in {**base, **(changes or {})}.items() if k not in without}

    payload = encode(members(CLAIMS, claims))
    if pad_payload:
        payload += "=" * (-len(payload) % 4)
    signing_input = encode(members(HEADER, header)) + "." + payload
    return signing_input + "." + base64url(sign(signing_input.encode()))


CONFORMING = token()
PROTECTED, PAYLOAD, SIGNATURE = CONFORMING.split(".")
AUTHORITIES = jwk_set(KEY.public_key())


# Clauses of the pinned document

def clause(section, text):
    return {"section": section, "text": text}


COMPACT_ONLY = clause("1", "JWT-SVIDs are JSON Web Signature (JWS) data structures utilizing JWS Compact Serialization in all cases. JWS JSON Serialization MUST NOT be used.")
OTHER_HEADERS = clause("2", "Any header not described here, registered or private, MUST NOT be included in the JWT-SVID JOSE Header.")
ALG = clause("2.1", "Validators receiving a token with the `alg` parameter set to a different value MUST reject the token.")
KID = clause("2.2", "The `kid` header is optional.")
TYP = clause("2.3", "If set, its value MUST be either `JWT` or `JOSE`.")
OTHER_CLAIMS = clause("3", "Registered claims not described in this document, in addition to private claims, MAY be used as implementers see fit.")
SUB = clause("3.1", "The `sub` claim MUST be set to the SPIFFE ID of the workload to which it is issued.")
SUB_PRIMARY = clause("3.1", "This is the primary claim against which workload identity is asserted.")
AUD = clause("3.2", "Validators MUST reject tokens without an `aud` claim set, or if the value that the validator identifies with is not present as an `aud` element.")
EXP = clause("3.3", "The `exp` claim MUST be set, and validators MUST reject tokens without this claim.")
SEMANTICS = clause("4", "JWT-SVID signing and validation semantics are the same as regular JWTs/JWSs.")
CHECK_ALG = clause("4", "Validators MUST ensure that the `alg` header is set to a supported value before processing.")
STEPS = clause("4", "JWT-SVID signatures are computed and validated following the steps outlined in [RFC 7519 section 7][2].")
AUD_EXP = clause("4", "The `aud` and `exp` claims MUST be present and processed according to [RFC 7519][1] sections [4.1.3][3] and [4.1.4][4].")
NO_AUD_EXP = clause("4", "Validators receiving tokens without the `aud` and `exp` claims set MUST reject the token.")
COMPACT = clause("5.1", "JWT-SVIDs MUST be serialized using the Compact Serialization method described in [RFC 7515 Section 3.1][5], as required by [RFC 7519 Section 1][12].")

OPERATIONS = {
    "validate_jwt_svid": (
        "Input: an object. token is the token exactly as received, and may hold characters that no JWT "
        "can have. audience is the one value the validator identifies with. jwt_authorities holds the JWT "
        "authorities of the trust domain named trust_domain, as a JWK Set (RFC 7517 §5). Validate the token "
        "as a JWT-SVID for that audience: its alg header (§2.1), its aud and exp claims (§3.2 and §3.3) and "
        "its signature (§4). The validator doesn't understand or support the extension urn:example:x, which "
        "one token lists in crit. Which SPIFFE IDs are authorized isn't part of the operation. §4 has signatures "
        "validated by the steps of RFC 7519 §7, where §7.2 requires a JWT to be rejected if any step fails, "
        "and its step 7 follows the JWS validation steps of RFC 7515 §5.2. Unless its case is about exp, a "
        "token expires at the end of 9999, so the outcome doesn't depend on the current time. §4 says what a "
        "validator must check, not that it must accept whatever passes, so every scored case expects a "
        "rejection, and no case has a value. A case whose outcome the text doesn't settle is unscored, and "
        "its ambiguity says why; this description doesn't decide it."),
}

ERROR_CATEGORIES = {
    "alg_not_permitted": ALG,
    "alg_missing": CHECK_ALG,
    "aud_missing": AUD,
    "aud_mismatch": AUD,
    "exp_missing": EXP,
    "expired": AUD_EXP,
    "signature": STEPS,
    "critical_header": STEPS,
    "serialization": COMPACT,
    "base64url": STEPS,
}


# Cases. The expected outcomes come from the quoted text, not from running
# anything. Numbers are in blocks by topic: 001 the conforming token, 010 alg,
# 020 aud, 030 exp and nbf, 040 signature, 050 other headers, 060
# serialization, 070 sub.

def case(number, rule, clauses, token, expected, fields, note, basis):
    out = {
        "id": f"V-JSVID-{number:03}",
        "operation": "validate_jwt_svid",
        "input": {
            "token": token,
            "audience": AUDIENCE,
            "trust_domain": "example.org",
            "jwt_authorities": AUTHORITIES,
        },
        "expected": expected,
        **fields,
        "basis": basis,
        "clauses": clauses,
        "rule": rule,
    }
    if note:
        out["note"] = note
    return out


def reject(number, rule, clauses, category, token, note=None):
    return case(number, rule, clauses, token, "reject", {"error_category": [category]},
                note, "mandatory")


def unscored(number, rule, clauses, token, ambiguity, note=None, basis="mandatory"):
    out = case(number, rule, clauses, token, None, {}, note, basis)
    out["ambiguity"] = ambiguity
    return out


VALID_ES256 = "The signature is a valid ES256 signature by the authority."
SUB_UNCHECKED = ("§3.1 says what the token's sub must be, but no text tells a validator to check it: §4 names "
                 "aud and exp only, and Appendix A doesn't list sub. Against that, §3.1 calls sub the "
                 "primary claim against which workload identity is asserted, ")


def cases():
    return [
        unscored(1, "conforming token", [SEMANTICS, CHECK_ALG, STEPS, AUD_EXP], CONFORMING,
                 "The token passes every check the text gives a validator, but no clause obliges a validator "
                 "to accept it. §4 says what a validator must check, not that it must accept whatever "
                 "passes, and RFC 7519 §7.2 leaves the acceptable algorithms to the application.",
                 "The other tokens in this group differ from this one only in what their case tests. An "
                 "adapter runs this case once before the scored cases, to check its own setup."),

        reject(10, "alg none with an empty signature", [ALG, CHECK_ALG], "alg_not_permitted",
               encode({**HEADER, "alg": "none"}) + "." + PAYLOAD + ".",
               "RFC 7518 §3.6 requires the empty signature for none."),
        reject(11, "alg HS256, keyed with the authority's public key", [ALG, CHECK_ALG],
               "alg_not_permitted", token({"alg": "HS256"}, sign=hmac_with_public_key),
               "HS256 is defined in RFC 7518 §3.2, which §2.1 doesn't list. The HMAC key is the PEM encoding "
               "of the authority's SubjectPublicKeyInfo, final line feed included."),
        reject(12, "alg es256 in lower case", [ALG, CHECK_ALG], "alg_not_permitted",
               token({"alg": "es256"}),
               "RFC 7515 §4.1.1 makes alg case-sensitive, so es256 isn't ES256. " + VALID_ES256),
        reject(13, "alg ES256K", [ALG, CHECK_ALG], "alg_not_permitted", token({"alg": "ES256K"}),
               "The §2.1 table doesn't list ES256K. " + VALID_ES256),
        reject(14, "no alg", [CHECK_ALG, STEPS], "alg_missing", token(without=("alg",)),
               "RFC 7515 §5.2 step 8 also says that alg must be present. " + VALID_ES256),

        reject(20, "no aud", [AUD, NO_AUD_EXP], "aud_missing", token(without=("aud",))),
        reject(21, "aud is an empty array", [AUD], "aud_mismatch", token(claims={"aud": []}),
               "The claim is there, but the validator's value isn't one of its elements."),
        reject(22, "aud with one other value", [AUD], "aud_mismatch",
               token(claims={"aud": ["billing"]})),
        reject(23, "aud with two other values", [AUD], "aud_mismatch",
               token(claims={"aud": ["billing", "archive"]})),
        reject(24, "aud value that differs in case", [AUD, AUD_EXP], "aud_mismatch",
               token(claims={"aud": ["Reports"]}),
               "RFC 7519 §4.1.3 makes aud values case-sensitive, so Reports isn't reports."),
        reject(25, "aud string that starts with the validator's value", [AUD, AUD_EXP], "aud_mismatch",
               token(claims={"aud": "reports-archive"}),
               "RFC 7519 §4.1.3 allows a single string for one audience. The whole string is the value, so "
               "reports isn't present."),

        reject(30, "no exp", [EXP, NO_AUD_EXP], "exp_missing", token(without=("exp",))),
        reject(31, "exp in the past", [AUD_EXP], "expired", token(claims={"exp": START_OF_2020}),
               "exp is the start of 2020. RFC 7519 §4.1.4 requires the current time to be before exp, with a "
               "leeway of usually no more than a few minutes."),
        unscored(32, "nbf in the future", [OTHER_CLAIMS, SEMANTICS, AUD_EXP],
                 token(claims={"nbf": END_OF_9999 - 86400}),
                 "For rejecting: RFC 7519 §4.1.5 says that nbf identifies the time before which the JWT MUST "
                 "NOT be accepted for processing, and §4 says that validation semantics are the same as for "
                 "regular JWTs. Against an obligation: RFC 7519 §4.1 says that none of the registered claims "
                 "are intended to be mandatory to use or implement in all cases, and RFC 7519 §4 has claims "
                 "that an implementation doesn't understand ignored. §4 names only aud and exp for processing, "
                 "and §3 leaves other registered claims to agreement between the producing and consuming "
                 "applications.",
                 "nbf is one day before exp.", basis="optional"),
        unscored(33, "exp is a string of digits", [AUD_EXP], token(claims={"exp": str(END_OF_9999)}),
                 "RFC 7519 §4.1.4 requires the value to be a number, which is a rule for the claim. Neither it "
                 "nor §4 says what a validator does with a value of another type. The string can be read as "
                 "giving no expiration time, so that the claim can't be processed, or as the time its digits "
                 "give, which is the end of 9999."),

        reject(40, "payload changed after signing", [STEPS], "signature",
               PROTECTED + "." + encode({**CLAIMS, "sub": "spiffe://example.org/admin"}) + "." + SIGNATURE,
               "The header and signature are V-JSVID-001's, and sub is another SPIFFE ID. RFC 7515 §5.2 step "
               "8 fails."),
        reject(41, "signed with another key under the same kid", [STEPS], "signature",
               token(sign=lambda data: ecdsa(data, OTHER_KEY)),
               "The signature is a valid ES256 signature by a key that isn't an authority. RFC 7515 §5.2 step "
               "8 fails."),
        reject(42, "alg ES256 with an empty signature", [STEPS], "signature",
               PROTECTED + "." + PAYLOAD + ".",
               "RFC 7518 §3.4 says that ES256 validation fails if the signature isn't 64 octets, so RFC 7515 "
               "§5.2 step 8 fails."),
        reject(43, "ES256 signature in DER", [STEPS], "signature", token(sign=ecdsa_der),
               "R and S are those of a valid signature by the authority, but in the ASN.1 encoding, which is "
               "71 octets here. RFC 7518 §3.4 says that ES256 validation fails if the signature isn't 64 "
               "octets, so RFC 7515 §5.2 step 8 fails."),
        reject(44, "alg ES384 with a P-256 key", [STEPS], "signature",
               token({"alg": "ES384"}, sign=lambda data: ecdsa(data, digest=hashes.SHA384())),
               "The signature is 64 octets, by the authority's P-256 key over a SHA-384 digest. RFC 7518 §3.4 "
               "defines ES384 with P-384 and a 96-octet signature, so RFC 7515 §5.2 step 8 fails."),

        reject(50, "crit names an unknown extension", [STEPS], "critical_header",
               token({"crit": ["urn:example:x"], "urn:example:x": True}),
               "RFC 7515 §4.1.11 makes a JWS invalid if the recipient doesn't understand and support an "
               "extension that crit lists, and RFC 7515 §5.2 step 5 checks it. The case assumes that the "
               "validator doesn't understand or support urn:example:x; RFC 6963 §3.6 recommends urn:example "
               "names only for documentation, testing and experiments. §2 also allows neither header in a "
               "token, but doesn't say what a validator does about it, so the outcome doesn't rest on §2."),
        unscored(51, "typ at+jwt", [TYP], token({"typ": "at+jwt"}),
                 "§2.3 limits the value in the token, but doesn't say that a validator must reject another "
                 "one. RFC 7519 §5.1 has JWT implementations ignore typ, and leaves any processing of it to "
                 "the application."),
        unscored(52, "typ jwt in lower case", [TYP], token({"typ": "jwt"}),
                 "It isn't settled whether §2.3 allows the value: it gives JWT and JOSE, while RFC 7519 §5.1 "
                 "says that media type names aren't case-sensitive. If it doesn't, §2.3 still doesn't say that "
                 "a validator must reject the token."),
        unscored(53, "a header the document doesn't describe", [OTHER_HEADERS],
                 token({"x-extra": "a"}),
                 "§2 forbids the header in the token, but doesn't say that a validator must reject it. RFC "
                 "7515 §4 has header parameters that aren't understood ignored, unless crit lists them."),
        unscored(54, "no kid", [KID, STEPS], token(without=("kid",)),
                 "§2.2 makes the header optional, so a token without it conforms, but no clause obliges a "
                 "validator to accept the token, or says how to choose a key without kid. That holds here too, "
                 "where jwt_authorities has a single key.",
                 basis="optional"),

        reject(60, "JWS JSON Serialization", [COMPACT_ONLY, COMPACT, STEPS], "serialization",
               json.dumps({"protected": PROTECTED, "payload": PAYLOAD, "signature": SIGNATURE},
                          separators=(",", ":")),
               "V-JSVID-001's header, payload and signature in the flattened syntax of RFC 7515 §7.2.2. The "
               "string has no period, so RFC 7519 §7.2 step 1 fails."),
        reject(61, "two segments", [COMPACT, STEPS], "serialization", PROTECTED + "." + PAYLOAD,
               "V-JSVID-001 without its second period and signature. RFC 7515 §5.2 step 1 requires exactly "
               "two periods."),
        reject(62, "four segments", [COMPACT, STEPS], "serialization", CONFORMING + "." + SIGNATURE,
               "V-JSVID-001, then a period and its signature again. RFC 7515 §5.2 step 1 requires exactly two "
               "periods."),
        reject(63, "padded payload", [STEPS], "base64url",
               token(pad_payload=True),
               "RFC 7515 §5.2 step 6 requires the payload to be decoded following the restriction that no "
               "line breaks, whitespace, or other additional characters have been used, and RFC 7515 §2 "
               "defines base64url with all trailing = characters omitted, so the padding is additional and "
               "the step fails. The signature is a valid ES256 signature by the authority over the header and "
               "the padded payload as they appear."),
        reject(64, "padded signature", [STEPS], "base64url", CONFORMING + "==",
               "V-JSVID-001 with its signature padded. RFC 7515 §5.2 step 7 requires the signature to be "
               "decoded following the restriction that no line breaks, whitespace, or other additional "
               "characters have been used, and RFC 7515 §2 defines base64url with all trailing = characters "
               "omitted, so the padding is additional and the step fails."),
        reject(65, "line feed after the token", [STEPS], "base64url", CONFORMING + "\n",
               "V-JSVID-001 and a line feed. RFC 7515 §5.2 step 7 requires that no line breaks have been used "
               "in the encoded signature."),

        unscored(70, "no sub", [SUB, SUB_PRIMARY], token(without=("sub",)),
                 SUB_UNCHECKED + "and this token asserts none."),
        unscored(71, "sub isn't a SPIFFE ID", [SUB, SUB_PRIMARY], token(claims={"sub": "workload"}),
                 SUB_UNCHECKED + "and this value isn't a SPIFFE ID."),
    ]


def main(out=OUT):
    manifest = {
        "format": "spiffe-conformance-vectors",
        "format_version": 1,
        "group": "jwt-svid",
        "spec": SPEC,
        "operations": OPERATIONS,
        "error_categories": ERROR_CATEGORIES,
        "cases": cases(),
    }
    with open(out, "w", encoding="ascii", newline="\n") as f:
        f.write(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    if len(sys.argv) > 2 or sys.argv[1:2] in (["-h"], ["--help"]):
        sys.exit(__doc__)
    main(*sys.argv[1:])
