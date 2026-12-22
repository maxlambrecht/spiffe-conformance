"""Generate vectors/bundle-selection.json.

Usage:
    python3 tools/generate_bundle_selection.py [OUT]

OUT defaults to the manifest in this repository. The output is reproducible:
keys are derived from fixed labels, claims, serial numbers and validity are
fixed, and ECDSA nonces are deterministic (RFC 6979). CI regenerates the
manifest with cryptography==51.0.1 and fails if a byte differs.

The private keys are test keys that anyone can derive from this file, and the
X.509 leaf's is published in the manifest. Never trust them outside a test.

Every SVID verifies with an authority in one of its case's bundles. The scored
cases differ from the controls (V-BNDL-001, 002, 050 and 051) in whose bundle
that is. A published input never changes: to test something else, add a case
with a new number.
"""

import base64
import datetime
import hashlib
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "vectors", "bundle-selection.json")

SPEC = {
    "repository": "https://github.com/spiffe/spiffe",
    "commit": "14c9d4ff5094a8a6bd1613136bba3d4e46a799f7",
    "document": "standards/SPIFFE_Workload_API.md",
    "document_blob": "a749e1d86b246e2b8f565a531b9f2268306fa15a",
}

ORG, COM = "example.org", "example.com"  # the trust domains with a bundle
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def derive_key(label):
    digest = hashlib.sha512(b"spiffe-conformance test key: bundle " + label).digest()
    return ec.derive_private_key(int.from_bytes(digest, "big") % (P256_ORDER - 1) + 1,
                                 ec.SECP256R1())


def workload(trust_domain):
    return f"spiffe://{trust_domain}/workload"


# Tokens

END_OF_9999 = 253402300799
AUDIENCE = "reports"
ORG_JWT_KEY, COM_JWT_KEY = derive_key(b"jwt a"), derive_key(b"jwt b")


def base64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def encode(obj):
    return base64url(json.dumps(obj, separators=(",", ":")).encode())


def jwk_set(kid, key):
    numbers = key.public_key().public_numbers()
    return {"keys": [{
        "kty": "EC",
        "use": "jwt-svid",
        "kid": kid,
        "crv": "P-256",
        "x": base64url(numbers.x.to_bytes(32, "big")),
        "y": base64url(numbers.y.to_bytes(32, "big")),
    }]}


def token(trust_domain, key, kid, **claims):
    signing_input = encode({"alg": "ES256", "kid": kid, "typ": "JWT"}) + "." + encode(
        {"sub": workload(trust_domain), "aud": [AUDIENCE], "exp": END_OF_9999, **claims})
    r, s = utils.decode_dss_signature(
        key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    return signing_input + "." + base64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


JWT_BUNDLES = {ORG: jwk_set("key-a", ORG_JWT_KEY), COM: jwk_set("key-b", COM_JWT_KEY)}
SAME_KID_BUNDLES = {ORG: jwk_set("key-1", ORG_JWT_KEY), COM: jwk_set("key-1", COM_JWT_KEY)}
EMPTY_ORG_BUNDLES = {ORG: {"keys": []}, COM: JWT_BUNDLES[COM]}


# Certificates

NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
# The value RFC 5280 section 4.1.2.5 gives for "no well-defined expiration date".
NOT_AFTER = datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc)
KEY_USAGES = ("digital_signature", "content_commitment", "key_encipherment",
              "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
              "encipher_only", "decipher_only")
ORG_CA_KEY, COM_CA_KEY = derive_key(b"ca a"), derive_key(b"ca b")
SAME_NAME_CA_KEY = derive_key(b"ca b same name")
LEAF_KEY = derive_key(b"leaf")
# One key per intermediate, so that none completes the path of another case's leaf.
INTERMEDIATE_KEYS = {
    ORG: derive_key(b"intermediate"),
    "example.net": derive_key(b"intermediate example.net"),
    "sub." + ORG: derive_key(b"intermediate sub.example.org"),
    ORG + ".test": derive_key(b"intermediate example.org.test"),
}


def certificate(common_name, spiffe_id, key, issuer, issuer_key, ca):
    """Issue a certificate, self-signed when issuer is None."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    # The serial number is a digest of what identifies the certificate, so
    # that no two certificates of one issuer share it.
    issuer_point = issuer_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    digest = hashlib.sha256(f"{common_name}|{spiffe_id}|{issuer}|{ca}".encode() + issuer_point)
    serial = int.from_bytes(digest.digest()[:16], "big") >> 1
    usage = ("key_cert_sign", "crl_sign") if ca else ("digital_signature",)
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .issuer_name(issuer or subject)
               .public_key(key.public_key())
               .serial_number(serial)
               .not_valid_before(NOT_BEFORE)
               .not_valid_after(NOT_AFTER)
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
               .add_extension(x509.KeyUsage(**{k: k in usage for k in KEY_USAGES}), True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   issuer_key.public_key()), False)
               .add_extension(x509.SubjectAlternativeName(
                   [x509.UniformResourceIdentifier(spiffe_id)]), False))
    if not ca:
        builder = builder.add_extension(x509.ExtendedKeyUsage(
            [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False)
    return builder.sign(issuer_key, hashes.SHA256(), ecdsa_deterministic=True)


def authority(common_name, trust_domain, key):
    return certificate(common_name, f"spiffe://{trust_domain}", key, None, key, True)


def leaf(trust_domain, issuer, issuer_key):
    return certificate("workload", workload(trust_domain), LEAF_KEY, issuer.subject,
                       issuer_key, False)


def chain_through_intermediate(trust_domain, issuer, issuer_key):
    """A leaf and its intermediate, both with an ID in trust_domain. issuer is the intermediate's."""
    key = INTERMEDIATE_KEYS[trust_domain]
    intermediate = certificate("Intermediate", f"spiffe://{trust_domain}", key,
                               issuer.subject, issuer_key, True)
    return [leaf(trust_domain, intermediate, key), intermediate]


def der(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


ORG_CA, COM_CA = authority("CA a", ORG, ORG_CA_KEY), authority("CA b", COM, COM_CA_KEY)
SAME_NAME_CA = authority("CA a", COM, SAME_NAME_CA_KEY)
X509_BUNDLES = {ORG: [der(ORG_CA)], COM: [der(COM_CA)]}
SAME_NAME_BUNDLES = {ORG: [der(ORG_CA)], COM: [der(SAME_NAME_CA)]}
PRIVATE_KEY = base64.b64encode(LEAF_KEY.private_bytes(
    serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption())).decode()


# Clauses of the pinned document

def clause(section, text):
    return {"section": section, "text": text}


JWT_BUNDLE = clause("6.3", "When validating a JWT-SVID, the validator MUST use the bundle corresponding to the trust domain of the subject.")
JWT_NO_BUNDLE = clause("6.3", "If a JWT bundle for the specified trust domain is not present, then the token is untrusted.")
CLIENT_BUNDLE = clause("4.6", "When authenticating a client, the authenticator chooses the bundle representing the client\u2019s presented trust domain for validation.")
SERVER_BUNDLE = clause("4.6", "Similarly, when authenticating a server, the client uses the bundle representing the server\u2019s trust domain.")
X509_NO_BUNDLE = clause("4.6", "If no matching bundle is present for the SVID in use, then the peer is untrusted.")
X509_REQUIRED = clause("4.6", "This approach is required in order to account for the lack of widespread support for SAN URI Name Constraints in common X.509 libraries.")
X509_BUNDLE = [CLIENT_BUNDLE, SERVER_BUNDLE, X509_REQUIRED]

SCOPE = (
    "Which SPIFFE IDs are authorized isn't part of the operation. The text says which bundle a validator "
    "uses, not that it must accept whatever passes, so every scored case expects a rejection, and no case "
    "has a value. A rejection for another reason is also correct, so a rejection doesn't show how the "
    "validator chose a bundle.")

OPERATIONS = {
    "validate_jwt_with_bundles": (
        "Input: an object. token is the token exactly as received. audience is the one value the validator "
        "identifies with. bundles holds the JWT bundles the validator got, for example from the Workload "
        "API: it maps the name of each trust domain to its JWT authorities, as a JWK Set (RFC 7517 §5), "
        "which may have no keys. Validate the token as a JWT-SVID for that audience, with the bundle of the "
        "trust domain of its sub (§6.3). Every token passes the other checks of JWT-SVID §2 to §5, and its "
        "signature is valid under a key in one of the bundles. It expires at the end of 9999, so the outcome "
        "doesn't depend on the current time. " + SCOPE),
    "validate_x509_with_bundles": (
        "Input: an object. chain is the certificate chain a peer presents, leaf first. bundles holds the "
        "X.509 bundles the validator got, for example from the Workload API: it maps the name of each trust "
        "domain to its X.509 authorities. Each certificate is the base64 of its DER encoding. private_key is "
        "the leaf's private key, as the base64 of a DER PKCS #8 structure, for adapters that have to present "
        "the chain in a handshake; it is a public test key. Validate the peer's X.509-SVID for "
        "authentication purposes (X509-SVID §5), with the bundle of the trust domain of its SPIFFE ID "
        "(§4.6). The peer may be a client or a server: §4.6 has the same rule for both. Every leaf passes "
        "the checks of X509-SVID §5.2, and every chain passes the path validation algorithm of RFC 5280 §6.1 "
        "with an authority in one of the bundles, at any time from 2020 to 9999, when no certificate policy "
        "is required. " + SCOPE),
}

ERROR_CATEGORIES = {
    "jwt_other_bundle": JWT_BUNDLE,
    "jwt_no_bundle": JWT_NO_BUNDLE,
    "x509_other_bundle": clause("4.6", CLIENT_BUNDLE["text"] + " " + SERVER_BUNDLE["text"]),
    "x509_no_bundle": X509_NO_BUNDLE,
}


# Cases. The expected outcomes come from the quoted text, not from running
# anything. Numbers are in blocks by topic: 001 to 049 for JWT-SVIDs, with the
# controls at 001 and the scored cases from 010, and 050 to 099 for
# X.509-SVIDs, with the controls at 050 and the scored cases from 060.

def case(number, operation, rule, clauses, svid, bundles, expected, fields, note):
    out = {
        "id": f"V-BNDL-{number:03}",
        "operation": operation,
        "input": {**svid, "bundles": bundles},
        "expected": expected,
        **fields,
        "basis": "mandatory",
        "clauses": clauses,
        "rule": rule,
    }
    if note:
        out["note"] = note
    return out


def jwt_case(number, rule, clauses, token, bundles, expected, fields, note):
    return case(number, "validate_jwt_with_bundles", rule, clauses,
                {"token": token, "audience": AUDIENCE}, bundles, expected, fields, note)


def x509_case(number, rule, clauses, chain, bundles, expected, fields, note):
    return case(number, "validate_x509_with_bundles", rule, clauses,
                {"chain": [der(c) for c in chain], "private_key": PRIVATE_KEY},
                bundles, expected, fields, note)


def jwt_reject(number, rule, token, note, bundles=JWT_BUNDLES):
    return jwt_case(number, rule, [JWT_BUNDLE], token, bundles, "reject",
                    {"error_category": ["jwt_other_bundle"]}, note)


def jwt_reject_no_bundle(number, rule, token, note):
    return jwt_case(number, rule, [JWT_BUNDLE, JWT_NO_BUNDLE], token, JWT_BUNDLES, "reject",
                    {"error_category": ["jwt_no_bundle"]}, note)


def x509_reject(number, rule, chain, note, bundles=X509_BUNDLES):
    return x509_case(number, rule, X509_BUNDLE, chain, bundles, "reject",
                     {"error_category": ["x509_other_bundle"]}, note)


def x509_reject_no_bundle(number, rule, chain, note):
    return x509_case(number, rule, X509_BUNDLE + [X509_NO_BUNDLE], chain, X509_BUNDLES, "reject",
                     {"error_category": ["x509_no_bundle"]}, note)


def jwt_control(number, rule, token):
    out = jwt_case(number, rule, [JWT_BUNDLE], token, JWT_BUNDLES, None, {}, CONTROL)
    out["ambiguity"] = (
        "The bundle of the subject's trust domain verifies the token, but no clause obliges a validator to "
        "accept it. §6.3 says which bundle a validator must use, not that it must accept whatever verifies "
        "with it, and RFC 7519 §7.2 leaves the acceptable algorithms to the application.")
    return out


def x509_control(number, rule, chain):
    out = x509_case(number, rule, X509_BUNDLE, chain, X509_BUNDLES, None, {}, CONTROL)
    out["ambiguity"] = (
        "The bundle of the peer's trust domain validates the chain, but no clause obliges a validator to "
        "accept it. §4.6 says which bundle a validator uses, not that it must accept whatever validates "
        "with it, and RFC 5280 §6.2 lets an implementation further limit the valid paths.")
    return out


CONTROL = ("An adapter runs both controls of an operation once before its scored cases, to check that the "
           "implementation uses each of the two bundles.")
SUBDOMAIN = ("SPIFFE-ID §2.1 defines the trust domain name as the whole authority component, so "
             "sub.example.org isn't example.org, and there is no bundle for it. ")
ISSUER_ID = "As in V-BNDL-060, the issuer's SPIFFE ID isn't in the leaf's trust domain."
INTERMEDIATE_ID = ("example.org's CA issued the leaf through an intermediate with an ID in the leaf's trust "
                   "domain, which X509-SVID §3.2 allows. The path is valid with example.org's authority.")
PREFIX = ("The trust domain name is example.org.test, which only begins with example.org. There is no bundle "
          "for it. ")


def cases():
    return [
        jwt_control(1, "example.org's ID, signed by example.org's key", token(ORG, ORG_JWT_KEY, "key-a")),
        jwt_control(2, "example.com's ID, signed by example.com's key", token(COM, COM_JWT_KEY, "key-b")),

        jwt_reject(10, "example.org's ID, signed by example.com's key", token(ORG, COM_JWT_KEY, "key-b"),
                   "The kid and the signature match the key in example.com's bundle. The bundle to use is "
                   "example.org's, which has no key with that kid."),
        jwt_reject(11, "example.com's ID, signed by example.org's key", token(COM, ORG_JWT_KEY, "key-a"),
                   "V-BNDL-010 with the trust domains exchanged."),
        jwt_reject(12, "example.org's ID, signed by example.com's key, with the same kid in both bundles",
                   token(ORG, COM_JWT_KEY, "key-1"),
                   "V-BNDL-010, but each bundle has a key with the token's kid. The signature is valid only "
                   "under example.com's. A validator that keeps one key per kid for all trust domains may "
                   "keep example.org's, and then rejects the token too.",
                   SAME_KID_BUNDLES),
        jwt_reject(13, "example.org's ID, signed by example.com's key, with iss naming example.com",
                   token(ORG, COM_JWT_KEY, "key-b", iss=f"spiffe://{COM}"),
                   "V-BNDL-010 with an iss claim. §6.3 chooses the bundle by the subject, not by the issuer."),
        jwt_reject(14, "example.org's ID, signed by example.com's key, and example.org's bundle has no keys",
                   token(ORG, COM_JWT_KEY, "key-b"),
                   "V-BNDL-010, but example.org's JWK Set has an empty keys array. It is still the bundle to "
                   "use, and no signature verifies with it.",
                   EMPTY_ORG_BUNDLES),
        jwt_reject_no_bundle(15, "ID of a trust domain without a bundle",
                             token("example.net", ORG_JWT_KEY, "key-a"),
                             "The trust domain is example.net. The signature is valid under example.org's key."),
        jwt_reject_no_bundle(16, "ID of a subdomain of a trust domain with a bundle",
                             token("sub." + ORG, ORG_JWT_KEY, "key-a"),
                             SUBDOMAIN + "The signature is valid under example.org's key."),
        jwt_reject_no_bundle(17, "ID of a trust domain whose name begins with that of one with a bundle",
                             token(ORG + ".test", ORG_JWT_KEY, "key-a"),
                             PREFIX + "The signature is valid under example.org's key."),

        x509_control(50, "example.org's ID, issued by example.org's CA", [leaf(ORG, ORG_CA, ORG_CA_KEY)]),
        x509_control(51, "example.com's ID, issued by example.com's CA", [leaf(COM, COM_CA, COM_CA_KEY)]),

        x509_reject(60, "example.org's ID, issued by example.com's CA", [leaf(ORG, COM_CA, COM_CA_KEY)],
                    "The path is valid with example.com's authority. The bundle to use is example.org's, "
                    "whose authority didn't issue the certificate. The issuer's SPIFFE ID isn't in the leaf's trust "
                    "domain either, which X509-SVID §3.2 advises against, so a validator may reject for that "
                    "too. V-BNDL-063 is the same mistake without that reason."),
        x509_reject(61, "example.com's ID, issued by example.org's CA", [leaf(COM, ORG_CA, ORG_CA_KEY)],
                    "V-BNDL-060 with the trust domains exchanged. " + ISSUER_ID),
        x509_reject(62, "example.org's ID, issued by example.com's CA, and both CAs have the same name",
                    [leaf(ORG, SAME_NAME_CA, SAME_NAME_CA_KEY)],
                    "V-BNDL-060, but both authorities have the same subject name, with different keys. The "
                    "leaf's authority key identifier is that of example.com's. " + ISSUER_ID,
                    SAME_NAME_BUNDLES),
        x509_reject(63, "example.org's ID, issued by example.com's CA through an intermediate with "
                        "example.org's ID",
                    chain_through_intermediate(ORG, COM_CA, COM_CA_KEY),
                    "The intermediate's SPIFFE ID is spiffe://example.org. X509-SVID §3.2 lets a signing "
                    "certificate issue others in another trust domain, but the bundle to use is still "
                    "example.org's, and it holds neither the intermediate nor its issuer."),
        x509_reject_no_bundle(64, "ID of a trust domain without a bundle",
                              chain_through_intermediate("example.net", ORG_CA, ORG_CA_KEY),
                              "The trust domain is example.net. " + INTERMEDIATE_ID),
        x509_reject_no_bundle(65, "ID of a subdomain of a trust domain with a bundle",
                              chain_through_intermediate("sub." + ORG, ORG_CA, ORG_CA_KEY),
                              SUBDOMAIN + INTERMEDIATE_ID),
        x509_reject_no_bundle(66, "ID of a trust domain whose name begins with that of one with a bundle",
                              chain_through_intermediate(ORG + ".test", ORG_CA, ORG_CA_KEY),
                              PREFIX + INTERMEDIATE_ID),
    ]


def main(out=OUT):
    manifest = {
        "format": "spiffe-conformance-vectors",
        "format_version": 1,
        "group": "bundle-selection",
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
