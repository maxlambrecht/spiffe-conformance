"""Generate vectors/x509-svid.json.

Usage:
    python3 tools/generate_x509_svid.py [OUT]

OUT defaults to the manifest in this repository. The output is reproducible:
keys are derived from fixed labels, serial numbers and validity are fixed, and
ECDSA nonces are deterministic (RFC 6979). CI regenerates the manifest with
cryptography==51.0.1 and fails if a byte differs.

The private keys are test keys that anyone can derive from this file, and the
leaf's is published in the manifest. Never trust them outside a test.

Each certificate differs from the conforming leaf (V-XSVID-001) only in its
serial number, its signature and what its case tests. A published input never
changes: to test something else, add a case with a new number.
"""

import base64
import datetime
import hashlib
import json
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "vectors", "x509-svid.json")

SPEC = {
    "repository": "https://github.com/spiffe/spiffe",
    "commit": "14c9d4ff5094a8a6bd1613136bba3d4e46a799f7",
    "document": "standards/X509-SVID.md",
    "document_blob": "87d51bf3815f995f1138018c451a123dedca154d",
}


# Certificates

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
NOT_BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
# The value RFC 5280 section 4.1.2.5 gives for "no well-defined expiration date".
NOT_AFTER = datetime.datetime(9999, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc)
CA_NAME = "spiffe-conformance test CA"
KEY_USAGES = ("digital_signature", "content_commitment", "key_encipherment",
              "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
              "encipher_only", "decipher_only")
SERVER_AUTH, CLIENT_AUTH = ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH


def derive_key(label):
    digest = hashlib.sha512(b"spiffe-conformance test key: " + label).digest()
    return ec.derive_private_key(int.from_bytes(digest, "big") % (P256_ORDER - 1) + 1,
                                 ec.SECP256R1())


CA_KEY, LEAF_KEY = derive_key(b"x509-svid ca"), derive_key(b"x509-svid leaf")


def key_usage(*bits):
    return x509.KeyUsage(**{k: k in bits for k in KEY_USAGES})


def certificate(common_name, public_key, serial, extensions):
    """Sign a certificate with the test CA. extensions is (extension, critical) pairs."""
    subject = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)] if common_name else []
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name(subject))
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME)]))
               .public_key(public_key)
               .serial_number(serial)
               .not_valid_before(NOT_BEFORE)
               .not_valid_after(NOT_AFTER)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False))
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    return builder.sign(CA_KEY, hashes.SHA256(), ecdsa_deterministic=True)


def authority():
    return certificate(CA_NAME, CA_KEY.public_key(), 1, [
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (key_usage("key_cert_sign", "crl_sign"), True),
        (x509.SubjectAlternativeName([uri("spiffe://example.org")]), False),
    ])


uri, dns = x509.UniformResourceIdentifier, x509.DNSName
SPIFFE_ID = "spiffe://example.org/workload"


def leaf(serial, san=(uri(SPIFFE_ID),), san_critical=False, common_name="workload",
         ca=False, path_length=None, basic_constraints=True,
         usage=("digital_signature",), usage_critical=True,
         extended_usage=(SERVER_AUTH, CLIENT_AUTH), extended_usage_critical=False):
    """The conforming leaf, except for the arguments given. An empty san, usage
    or extended_usage leaves the extension out."""
    extensions = [(x509.AuthorityKeyIdentifier.from_issuer_public_key(CA_KEY.public_key()), False)]
    if san:
        extensions.append((x509.SubjectAlternativeName(san), san_critical))
    if basic_constraints:
        extensions.append((x509.BasicConstraints(ca, path_length), True))
    if usage:
        extensions.append((key_usage(*usage), usage_critical))
    if extended_usage:
        extensions.append((x509.ExtendedKeyUsage(extended_usage), extended_usage_critical))
    return certificate(common_name, LEAF_KEY.public_key(), serial, extensions)


# Clauses of the pinned document

def clause(section, text):
    return {"section": section, "text": text}


ID_IN_SAN = clause("2", "In an X.509 SVID, the corresponding SPIFFE ID is set as a URI type in the Subject Alternative Name extension")
ONE_URI = clause("2", "An X.509 SVID MUST contain exactly one URI SAN, and by extension, exactly one SPIFFE ID.")
OTHER_SANS = clause("2", "An X.509 SVID MAY contain any number of other SAN field types, including DNS SANs.")
NO_SUBJECT = clause("3.1", "The Subject field is not required, however the URI SAN extension MUST be marked as critical if Subject is omitted")
SIGNING_CERT = clause("3.2", "Signing certificates MUST NOT be used for authentication purposes.")
LEAF_CA = clause("4.1", "leaf certificates MUST set the `cA` field to `false`")
KU_REQUIRED = clause("4.3", "The key usage extension MUST be set on all SVIDs, and MUST be marked critical.")
KU_SIGNATURE = clause("4.3", "Leaf SVIDs MUST set `digitalSignature`.")
KU_OTHER = clause("4.3", "They MAY set `keyEncipherment` and/or `keyAgreement`")
EKU = clause("4.4", "Leaf SVIDs SHOULD include this extension, and it MAY be marked as critical.")
EKU_FIELDS = clause("4.4", "When included, fields `id-kp-serverAuth` and `id-kp-clientAuth` MUST be set.")
PROCEDURE = clause("5", "The procedure uses standard X.509 validation, in addition to a small set of SPIFFE-specific validation steps.")
PATH_VALIDATION = clause("5.1", "The validation of trust in a given SVID is based on standard X.509 path validation, and MUST follow [RFC 5280][1] path validation semantics.")
LEAF_PURPOSE = clause("5.2", "we must ensure that 1) the certificate is a leaf certificate")
CHECK_LEAF = clause("5.2", "When validating an X.509 SVID for authentication purposes, the validator MUST ensure that the `cA` field in the basic constraints extension is set to `false`, and that `keyCertSign` and `cRLSign` are not set in the key usage extension.")
CHECK_SCHEME = clause("5.2", "The validator MUST also ensure that the scheme of the SPIFFE ID is set to `spiffe`")
CHECK_PATH = clause("5.2", "MUST ensure that the SPIFFE ID has a non-root path component")
CHECK_ONE_URI = clause("5.2", "SVIDs containing more than one URI SAN MUST be rejected.")

OPERATIONS = {
    "validate_svid": (
        "Input: an object. chain is the certificate chain a peer presents, leaf first; authorities "
        "holds the X.509 authorities of the trust domain named trust_domain; each certificate is the base64 of "
        "its DER encoding. private_key is the leaf's private key, as the base64 of a DER PKCS #8 "
        "structure, for adapters that have to present the chain in a handshake; it is a public test key. "
        "Validate the peer's X.509-SVID for authentication purposes (§5): path validation against "
        "authorities (§5.1) and leaf validation (§5.2). Which SPIFFE IDs are authorized isn't part of the "
        "operation. Every chain is one certificate, issued by the one authority, that passes the path "
        "validation algorithm of RFC 5280 §6.1 at any time from 2020 to 9999 when no certificate policy is "
        "required, so the cases differ only in the leaf's own fields. §5 says what a validator must ensure, not that it must accept whatever "
        "passes, so every scored case expects a rejection, and no case has a value. A case whose outcome "
        "the text doesn't settle is unscored, and its ambiguity says why; this description doesn't decide "
        "it."),
}

ERROR_CATEGORIES = {
    "uri_san_missing": ONE_URI,
    "uri_san_multiple": CHECK_ONE_URI,
    "scheme": CHECK_SCHEME,
    "root_path": CHECK_PATH,
    "ca_true": CHECK_LEAF,
    "key_cert_sign": CHECK_LEAF,
    "crl_sign": CHECK_LEAF,
}


# Cases. The expected outcomes come from the quoted text, not from running
# anything. Numbers are in blocks by topic: 001 leaves that §2 to §4 allow, 020
# number of URI SANs, 030 scheme, 040 path, 050 basic constraints, 060 key
# usage, 070 extended key usage.

def case(number, rule, clauses, expected, fields, note, basis, changes):
    out = {
        "id": f"V-XSVID-{number:03}",
        "operation": "validate_svid",
        "input": {
            "chain": [der(leaf(1000 + number, **changes))],
            "private_key": PRIVATE_KEY,
            "trust_domain": "example.org",
            "authorities": [AUTHORITY],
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


def reject(number, rule, clauses, categories, note=None, **changes):
    return case(number, rule, clauses, "reject", {"error_category": categories},
                note, "mandatory", changes)


def unscored(number, rule, clauses, ambiguity, note=None, basis="mandatory", **changes):
    out = case(number, rule, clauses, None, {}, note, basis, changes)
    out["ambiguity"] = ambiguity
    return out


def der(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


AUTHORITY = der(authority())
PRIVATE_KEY = base64.b64encode(LEAF_KEY.private_bytes(
    serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption())).decode()

DNS_NAME = dns("workload.example.org")
OTHER_ID = uri("spiffe://example.org/other")
HTTPS_URI = uri("https://example.org/workload")

NO_ID = ("§2 sets the SPIFFE ID as a URI SAN. Without one the certificate carries no SPIFFE ID, so a "
         "validator can't ensure what §5.2 requires of the SPIFFE ID's scheme and path.")
MAY_LIMIT = ("§5 and §5.2 say what a validator must ensure, not that it must accept whatever passes, and RFC "
             "5280 §6.2 lets an implementation further limit the valid paths.")


def cases():
    return [
        unscored(1, "conforming leaf",
                 [PROCEDURE, PATH_VALIDATION, CHECK_LEAF, CHECK_SCHEME, CHECK_PATH],
                 "The certificate passes every check in §5.2, but no clause obliges a validator to accept it. "
                 + MAY_LIMIT,
                 "The certificate meets the leaf requirements of §2 to §4. The other certificates in this "
                 "group differ from it only in what their case tests. An adapter runs this case once before "
                 "the scored cases, to check its own setup."),
        unscored(2, "DNS SAN before the URI SAN", [OTHER_SANS, PATH_VALIDATION],
                 "§5.2 limits the number of URI SANs only, but no clause obliges a validator to accept this "
                 "certificate. The permission in §2 is about what a certificate may contain. " + MAY_LIMIT,
                 basis="optional", san=(DNS_NAME, uri(SPIFFE_ID))),
        unscored(3, "empty Subject and critical SAN extension", [NO_SUBJECT, PATH_VALIDATION],
                 "RFC 5280 §4.2 requires applications to recognize the SAN extension, so its criticality alone "
                 "is no reason to reject, but no clause obliges a validator to accept this certificate. The "
                 "permission in §3.1 is about what a certificate may leave out. " + MAY_LIMIT,
                 "The SAN extension is critical because §3.1 requires it when the Subject is empty.",
                 basis="optional", common_name=None, san_critical=True),
        unscored(4, "keyAgreement set next to digitalSignature", [KU_OTHER, PATH_VALIDATION],
                 "In the key usage extension, §5.2 excludes keyCertSign and cRLSign only, but no clause obliges "
                 "a validator to accept this certificate. The permission in §4.3 is about what a certificate "
                 "may contain. " + MAY_LIMIT,
                 basis="optional", usage=("digital_signature", "key_agreement")),
        unscored(5, "critical extended key usage extension", [EKU, PATH_VALIDATION],
                 "RFC 5280 §4.2 requires applications to recognize the extended key usage extension, so its "
                 "criticality alone is no reason to reject, but no clause obliges a validator to accept this "
                 "certificate. The permission in §4.4 is about how a certificate may mark the extension. "
                 + MAY_LIMIT,
                 basis="optional", extended_usage_critical=True),
        unscored(6, "no extended key usage extension", [EKU, PATH_VALIDATION],
                 "§4.4 recommends the extension without requiring it, and §5.2 doesn't ask the validator to "
                 "check it, so no clause obliges a validator to reject. None obliges it to accept either: RFC "
                 "5280 §4.2.1.12 lets an application require the extension and a particular purpose in it.",
                 basis="recommended", extended_usage=None),

        reject(20, "no SAN extension", [ID_IN_SAN, ONE_URI, CHECK_SCHEME, CHECK_PATH],
               ["uri_san_missing"], NO_ID, san=None),
        reject(21, "SAN extension without a URI SAN", [ID_IN_SAN, ONE_URI, CHECK_SCHEME, CHECK_PATH],
               ["uri_san_missing"], NO_ID + " The SAN extension has one DNS SAN.", san=(DNS_NAME,)),
        reject(22, "two different SPIFFE IDs", [CHECK_ONE_URI], ["uri_san_multiple"],
               san=(uri(SPIFFE_ID), OTHER_ID)),
        reject(23, "the same SPIFFE ID twice", [CHECK_ONE_URI], ["uri_san_multiple"],
               "§5.2 counts URI SANs, not distinct values.", san=(uri(SPIFFE_ID), uri(SPIFFE_ID))),
        reject(24, "a SPIFFE ID, then an https URI", [CHECK_ONE_URI], ["uri_san_multiple"],
               "§5.2 counts every URI SAN, whatever its scheme.", san=(uri(SPIFFE_ID), HTTPS_URI)),
        reject(25, "an https URI, then a SPIFFE ID", [CHECK_ONE_URI], ["uri_san_multiple"],
               "§5.2 counts every URI SAN, whatever its scheme.", san=(HTTPS_URI, uri(SPIFFE_ID))),
        reject(26, "two SPIFFE IDs with a DNS SAN between them", [CHECK_ONE_URI], ["uri_san_multiple"],
               san=(uri(SPIFFE_ID), DNS_NAME, OTHER_ID)),

        reject(30, "one URI SAN with the https scheme", [CHECK_SCHEME], ["scheme"], san=(HTTPS_URI,)),
        unscored(31, "uppercase scheme", [CHECK_SCHEME, PATH_VALIDATION],
                 "The scheme meets the §5.2 check: SPIFFE-ID §2.4 and RFC 5280 §4.2.1.6 say that it is "
                 "case-insensitive. The outcome is open only because no clause obliges a validator to accept "
                 "the certificate. " + MAY_LIMIT,
                 "The URI SAN is SPIFFE://example.org/workload.",
                 san=(uri("SPIFFE://example.org/workload"),)),

        reject(40, "SPIFFE ID without a path", [CHECK_PATH], ["root_path"],
               "The URI SAN is spiffe://example.org.", san=(uri("spiffe://example.org"),)),

        reject(50, "cA true", [CHECK_LEAF], ["ca_true"],
               "The key usage extension is the conforming leaf's, without keyCertSign.", ca=True),
        reject(51, "cA true with a path length constraint of 0", [CHECK_LEAF], ["ca_true"],
               "The key usage extension is the conforming leaf's, without keyCertSign. The certificate "
               "therefore also breaks RFC 5280 §4.2.1.9, which allows a path length constraint only when "
               "keyCertSign is set.",
               ca=True, path_length=0),
        reject(52, "signing certificate whose SPIFFE ID has a path",
               [SIGNING_CERT, CHECK_LEAF], ["ca_true", "key_cert_sign", "crl_sign"],
               "cA is true, and keyCertSign and cRLSign are set next to digitalSignature. The path also "
               "breaks §3.2, which allows no path component in a signing certificate's SPIFFE ID.",
               ca=True, usage=("digital_signature", "key_cert_sign", "crl_sign")),
        unscored(53, "no basic constraints extension", [CHECK_LEAF, LEAF_PURPOSE, LEAF_CA],
                 "§5.2 requires the validator to ensure that a field in the basic constraints extension is "
                 "false, and there is no extension to hold it, so the check can be read as failing. Against "
                 "that, §5.2 gives the purpose of its checks as ensuring that the certificate is a leaf "
                 "certificate, and RFC 5280 §4.2.1.9 treats a certificate without the extension like one "
                 "whose cA isn't asserted: neither key may verify certificate signatures. The text doesn't say "
                 "which reading applies.",
                 basic_constraints=False),

        reject(60, "keyCertSign set", [CHECK_LEAF], ["key_cert_sign"],
               "cA is false. The certificate therefore also breaks RFC 5280 §4.2.1.9, which allows "
               "keyCertSign only when cA is true.",
               usage=("digital_signature", "key_cert_sign")),
        reject(61, "cRLSign set", [CHECK_LEAF], ["crl_sign"],
               "cA is false.", usage=("digital_signature", "crl_sign")),
        unscored(62, "no key usage extension", [KU_REQUIRED, CHECK_LEAF],
                 "§4.3 requires the extension in the certificate. The check §5.2 gives the validator is that "
                 "keyCertSign and cRLSign are not set, which a certificate without the extension can be read "
                 "as meeting. The text doesn't say whether a validator must reject a certificate that breaks "
                 "§4.3 in another way.",
                 usage=None),
        unscored(63, "digitalSignature not set", [KU_SIGNATURE, CHECK_LEAF],
                 "§4.3 requires digitalSignature in the certificate, but §5.2 doesn't ask the validator to "
                 "check it. The text doesn't say whether a validator must reject a certificate that breaks "
                 "§4.3 in this way.",
                 "keyAgreement is set instead, because RFC 5280 §4.2.1.3 requires at least one bit.",
                 usage=("key_agreement",)),
        unscored(64, "key usage extension not critical", [KU_REQUIRED, CHECK_LEAF],
                 "§4.3 requires the extension to be critical in the certificate, but §5.2 doesn't ask the "
                 "validator to check that. The text doesn't say whether a validator must reject a "
                 "certificate that breaks §4.3 in this way.",
                 usage_critical=False),

        unscored(70, "extended key usage with id-kp-serverAuth only", [EKU_FIELDS, PATH_VALIDATION],
                 "§4.4 requires both id-kp-serverAuth and id-kp-clientAuth in the certificate when the "
                 "extension is included, but §5.2 doesn't ask the validator to check the extension. RFC 5280 "
                 "§4.2.1.12 allows a certificate to be used only for the purposes its extension lists, so this "
                 "one can't be used for client authentication. For server authentication the text doesn't say "
                 "whether a validator must reject a certificate that breaks §4.4. The operation doesn't fix "
                 "the peer's role, so the case has no single outcome.",
                 extended_usage=(SERVER_AUTH,)),
    ]


def main(out=OUT):
    manifest = {
        "format": "spiffe-conformance-vectors",
        "format_version": 1,
        "group": "x509-svid",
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
