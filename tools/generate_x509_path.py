"""Generate vectors/x509-path.json.

Usage:
    python3 tools/generate_x509_path.py [OUT]

OUT defaults to the manifest in this repository. The output is reproducible:
keys are derived from fixed labels, serial numbers and validity are fixed, and
ECDSA nonces are deterministic (RFC 6979). CI regenerates the manifest with
cryptography==51.0.1 and fails if a byte differs.

The private keys are test keys that anyone can derive from this file, and the
leaf's is published in the manifest. Never trust them outside a test.

Each case has its own intermediates, by name and key, and its own authority
where that differs from the group's. So no certificate of one case completes a
path of another, and a validator that remembers intermediates gives the same
answers in any order. A published input never changes: to test something else,
add a case with a new number.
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
OUT = os.path.join(ROOT, "vectors", "x509-path.json")

SPEC = {
    "repository": "https://github.com/spiffe/spiffe",
    "commit": "14c9d4ff5094a8a6bd1613136bba3d4e46a799f7",
    "document": "standards/X509-SVID.md",
    "document_blob": "87d51bf3815f995f1138018c451a123dedca154d",
}


# Certificates

P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def utc(*fields):
    return datetime.datetime(*fields, tzinfo=datetime.timezone.utc)


NOT_BEFORE = utc(2020, 1, 1)
# The value RFC 5280 section 4.1.2.5 gives for "no well-defined expiration date".
NOT_AFTER = utc(9999, 12, 31, 23, 59, 59)
EXPIRED = {"not_after": utc(2020, 2, 1)}
NOT_YET_VALID = {"not_before": utc(9999, 1, 1)}
KEY_USAGES = ("digital_signature", "content_commitment", "key_encipherment",
              "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign",
              "encipher_only", "decipher_only")
TRUST_DOMAIN = "example.org"
SPIFFE_ID = "spiffe://example.org/workload"


def derive_key(label):
    digest = hashlib.sha512(b"spiffe-conformance test key: x509-path " + label.encode()).digest()
    return ec.derive_private_key(int.from_bytes(digest, "big") % (P256_ORDER - 1) + 1,
                                 ec.SECP256R1())


class Party:
    """The name and key of a certificate's subject. key_label is only for a second key under one name."""

    def __init__(self, name, key_label=None):
        self.name = "x509-path " + name
        self.key = derive_key(key_label or name)


CA, LEAF = Party("CA"), Party("leaf")


def x509_name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def key_usage(*bits):
    return x509.KeyUsage(**{k: k in bits for k in KEY_USAGES})


def uri_san(uri):
    return x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)])


def certificate(serial, subject, issuer, extensions, signer=None, issuer_name=None,
                not_before=NOT_BEFORE, not_after=NOT_AFTER):
    """Issue a certificate. extensions is (extension, critical) pairs.

    The authority key identifier is always that of issuer, whoever signs. A
    validator that looks for the issuer by key identifier then finds it, and
    has to check the signature or the name to reject the certificate.
    """
    builder = (x509.CertificateBuilder()
               .subject_name(x509_name(subject.name))
               .issuer_name(x509_name(issuer_name or issuer.name))
               .public_key(subject.key.public_key())
               .serial_number(serial)
               .not_valid_before(not_before)
               .not_valid_after(not_after)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject.key.public_key()), False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                   issuer.key.public_key()), False))
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    return builder.sign((signer or issuer).key, hashes.SHA256(), ecdsa_deterministic=True)


def signing(serial, subject, issuer, ca=True, path_length=None, basic_constraints=True,
            usage=("key_cert_sign", "crl_sign"), spiffe_id="spiffe://example.org", extra=(), **changes):
    """A conforming authority or intermediate, except for the arguments given."""
    extensions = []
    if basic_constraints:
        extensions.append((x509.BasicConstraints(ca, path_length), True))
    extensions += [(key_usage(*usage), True), (uri_san(spiffe_id), False), *extra]
    return certificate(serial, subject, issuer, extensions, **changes)


def leaf(serial, issuer, subject=LEAF, spiffe_id=SPIFFE_ID, extra=(), **changes):
    """A leaf that passes the checks of X509-SVID section 5.2, except for the arguments given."""
    return certificate(serial, subject, issuer, [
        (uri_san(spiffe_id), False),
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (key_usage("digital_signature"), True),
        (x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False),
        *extra], **changes)


def der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def b64(data):
    return base64.b64encode(data).decode()


AUTHORITY = signing(1, CA, CA)
PRIVATE_KEY = b64(LEAF.key.private_bytes(
    serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption()))

# An extension no validator knows: its OID is in the arc RFC 5612 reserves for examples.
UNKNOWN_CRITICAL = {"extra": [(x509.UnrecognizedExtension(
    x509.ObjectIdentifier("1.3.6.1.4.1.32473.1"), b"\x05\x00"), True)]}


def uri_constraint(permitted=None, excluded=None):
    def subtree(host):
        return host and [x509.UniformResourceIdentifier(host)]
    return {"extra": [(x509.NameConstraints(subtree(permitted), subtree(excluded)), True)]}


# Chains, leaf first. A case's serial numbers start at serial(number).

def serial(number):
    return 1000 + 10 * number


def one_intermediate(number, leaf_changes=None, changes=None, authority=CA):
    """A leaf and its intermediate, with the changes given to each."""
    n, issuer = serial(number), Party(f"intermediate {number:03}")
    return [leaf(n, issuer, **leaf_changes or {}),
            signing(n + 1, issuer, authority, **changes or {})]


def two_intermediates(number, upper_changes=None):
    """A leaf and two intermediates. upper_changes is for the one the authority issued."""
    n = serial(number)
    upper, lower = Party(f"intermediate {number:03} A"), Party(f"intermediate {number:03} B")
    return [leaf(n, lower), signing(n + 1, lower, upper),
            signing(n + 2, upper, CA, **upper_changes or {})]


def changed_after_signing(number):
    signed = der(leaf(serial(number), CA, spiffe_id="spiffe://example.org/workload-a"))
    return [signed.replace(b"/workload-a", b"/workload-b")]


def issued_by_workload(number):
    n, workload = serial(number), Party(f"workload {number:03}")
    return [leaf(n, workload), leaf(n + 1, CA, subject=workload, spiffe_id="spiffe://example.org/other")]


def self_issued(number):
    """The lower intermediate has the name of the upper one, which issued it, and a new key."""
    n, name = serial(number), f"intermediate {number:03}"
    upper, lower = Party(name), Party(name, name + " next key")
    return [leaf(n, lower), signing(n + 1, lower, upper), signing(n + 2, upper, CA, path_length=0)]


def own_root(number):
    n, root = serial(number), Party(f"other CA {number:03}")
    return [leaf(n, root), signing(n + 1, root, root)]


def own_authority(number, **changes):
    """The chain and authorities of a case whose authority isn't the group's."""
    authority = Party(f"CA {number:03}")
    return {"chain": one_intermediate(number, authority=authority),
            "authorities": [signing(serial(number) + 2, authority, authority, **changes)]}


# Clauses of the pinned document

def clause(section, text):
    return {"section": section, "text": text}


PATH_VALIDATION = clause("5.1", "The validation of trust in a given SVID is based on standard X.509 path validation, and MUST follow [RFC 5280][1] path validation semantics.")
ISSUER_ID = clause("3.2", "If present, the SPIFFE ID of a signing certificate MUST NOT have a path component, and SHOULD reside in the trust domain of any leaf SVIDs it issues.")

OPERATIONS = {
    "validate_svid": (
        "Input: an object. chain is the certificate chain a peer presents, leaf first; authorities "
        "holds the X.509 authorities of the trust domain named trust_domain; each certificate is the base64 of "
        "its DER encoding. private_key is the leaf's private key, as the base64 of a DER PKCS #8 "
        "structure, for adapters that have to present the chain in a handshake; it is a public test key. "
        "Validate the peer's X.509-SVID for authentication purposes (§5), at the current time and with no "
        "certificates but these: path validation against authorities (§5.1) and leaf validation (§5.2). Which "
        "SPIFFE IDs are authorized isn't part of the operation. This group tests path validation, so every "
        "leaf passes the checks of §5.2. In a scored case, the certificates form no path that passes the "
        "algorithm of RFC 5280 §6.1, which RFC 5280 §6.2 calls the minimum conditions for a valid path. The "
        "note begins with the steps that fail. In an unscored case they form one that passes when no certificate "
        "policy is required, and the ambiguity says why a validator may still reject it. Every certificate is "
        "valid from 2020 to the end of 9999, except the one that V-XPATH-030 to V-XPATH-034 are each about. "
        "Every scored case expects a rejection, and no case has a value."),
}

# Every rule is a step of RFC 5280 section 6.1, which section 5.1 of the pinned document makes mandatory.
ERROR_CATEGORIES = {name: PATH_VALIDATION for name in (
    "signature", "issuer_name", "validity_period", "not_a_ca", "key_cert_sign", "path_length",
    "critical_extension", "name_constraints")}


# Cases. The expected outcomes come from the quoted text and RFC 5280, not
# from running anything. Numbers are in blocks by topic: 001 paths to check the
# setup, 010 signatures, 020 names, 030 validity, 040 issuers that aren't CAs,
# 050 path length, 060 critical extensions, 070 name constraints, 080 building
# the path, 090 SPIFFE IDs of intermediates.

def case(number, rule, chain, authorities, expected, fields, note, basis="mandatory",
         clauses=(PATH_VALIDATION,)):
    return {
        "id": f"V-XPATH-{number:03}",
        "operation": "validate_svid",
        "input": {
            "chain": [b64(c if isinstance(c, bytes) else der(c)) for c in chain],
            "private_key": PRIVATE_KEY,
            "trust_domain": TRUST_DOMAIN,
            "authorities": [b64(der(c)) for c in authorities],
        },
        "expected": expected,
        **fields,
        "basis": basis,
        "clauses": list(clauses),
        "rule": rule,
        "note": note,
    }


def reject(number, rule, step, categories, note, chain):
    return case(number, rule, chain, [AUTHORITY], "reject", {"error_category": categories},
                f"Fails RFC 5280 {step}. {note}")


def unscored(number, rule, ambiguity, note, chain, authorities=(AUTHORITY,), **fields):
    out = case(number, rule, chain, authorities, None, {}, f"Passes RFC 5280 §6.1. {note}", **fields)
    out["ambiguity"] = ambiguity
    return out


SETUP = ("An adapter runs this case and V-XPATH-{:03} once each before the scored cases, to check its own setup.")
NO_DUTY = ("The path is valid, but no clause obliges a validator to accept it. §5.1 says which validation a "
           "validator must follow, not that it must accept whatever passes, and RFC 5280 §6.2 lets an "
           "implementation further limit the valid paths.")
ANCHOR = ("The implementation chooses. RFC 5280 §6.1.1 takes only a name and a public key from the "
          "authority. RFC 5280 §6.2 leaves an implementation free to process or ignore anything else in the authority's "
          "certificate, such as {}.")
KEY_CERT_SIGN_SET = ("keyCertSign is set, so the certificate also breaks RFC 5280 §4.2.1.9, which allows it only "
                     "when cA is true.")
UNKNOWN_OID = ("The extension's OID, 1.3.6.1.4.1.32473.1, is in the arc that RFC 5612 reserves for examples, so no "
               "validator should recognize it.")
UNSUPPORTED = (" A validator that doesn't support URI name constraints must reject the path too, because the "
               "extension is critical (RFC 5280 §4.2.1.10). So a pass doesn't show that the constraint was "
               "evaluated.")


def cases():
    return [
        unscored(1, "path with one intermediate", NO_DUTY, SETUP.format(2), one_intermediate(1)),
        unscored(2, "path with two intermediates", NO_DUTY, SETUP.format(1), two_intermediates(2)),

        reject(10, "leaf signed by another key", "§6.1.3(a)(1)", ["signature"],
               "The leaf's issuer name and authority key identifier are the authority's, but the authority's key "
               "doesn't verify the signature.",
               [leaf(serial(10), CA, signer=Party("stranger 010"))]),
        reject(11, "leaf changed after it was signed", "§6.1.3(a)(1)", ["signature"],
               "The leaf was signed with the SPIFFE ID spiffe://example.org/workload-a, and now has "
               "spiffe://example.org/workload-b.",
               changed_after_signing(11)),
        reject(12, "intermediate signed by another key", "§6.1.3(a)(1)", ["signature"],
               "The intermediate's issuer name and authority key identifier are the authority's, but the "
               "authority's key doesn't verify the signature.",
               one_intermediate(12, changes={"signer": Party("stranger 012")})),

        reject(20, "leaf with an issuer name that isn't its issuer's", "§6.1.3(a)(4)", ["issuer_name"],
               "The intermediate's key verifies the leaf's signature, but the leaf's issuer name isn't the "
               "intermediate's subject.",
               one_intermediate(20, leaf_changes={"issuer_name": "x509-path other name 020"})),
        reject(21, "intermediate with an issuer name that isn't its issuer's", "§6.1.3(a)(4)", ["issuer_name"],
               "The authority's key verifies the intermediate's signature, but the intermediate's issuer name "
               "isn't the authority's subject.",
               one_intermediate(21, changes={"issuer_name": "x509-path other name 021"})),

        reject(30, "expired leaf", "§6.1.3(a)(2)", ["validity_period"],
               "The leaf expired on 1 February 2020.", one_intermediate(30, leaf_changes=EXPIRED)),
        reject(31, "leaf that isn't valid yet", "§6.1.3(a)(2)", ["validity_period"],
               "The leaf is valid from 1 January 9999.", one_intermediate(31, leaf_changes=NOT_YET_VALID)),
        reject(32, "expired intermediate", "§6.1.3(a)(2)", ["validity_period"],
               "The intermediate expired on 1 February 2020.", one_intermediate(32, changes=EXPIRED)),
        reject(33, "intermediate that isn't valid yet", "§6.1.3(a)(2)", ["validity_period"],
               "The intermediate is valid from 1 January 9999.", one_intermediate(33, changes=NOT_YET_VALID)),
        unscored(34, "expired authority", ANCHOR.format("its validity period"),
                 "The authority expired on 1 February 2020. The other certificates are valid.",
                 **own_authority(34, **EXPIRED)),

        reject(40, "intermediate with cA false", "§6.1.4(k)", ["not_a_ca"],
               KEY_CERT_SIGN_SET, one_intermediate(40, changes={"ca": False})),
        reject(41, "intermediate without a basic constraints extension", "§6.1.4(k)", ["not_a_ca"],
               "The step requires the extension in a version 3 certificate, which this is. keyCertSign is set.",
               one_intermediate(41, changes={"basic_constraints": False})),
        reject(42, "intermediate without keyCertSign", "§6.1.4(n)", ["key_cert_sign"],
               "cA is true. The key usage extension has digitalSignature and cRLSign.",
               one_intermediate(42, changes={"usage": ("digital_signature", "crl_sign")})),
        reject(44, "leaf issued by another workload's SVID", "§6.1.4(k) and (n)", ["not_a_ca", "key_cert_sign"],
               "The issuer is itself a leaf SVID, spiffe://example.org/other: cA is false and keyCertSign isn't "
               "set.",
               issued_by_workload(44)),

        reject(50, "path length constraint of 0 above another intermediate", "§6.1.4(l)", ["path_length"],
               "The authority issued the intermediate with the constraint, and that one issued another "
               "intermediate, which issued the leaf.",
               two_intermediates(50, upper_changes={"path_length": 0})),
        unscored(53, "path length constraint of 0 above a self-issued intermediate",
                 "An implementation may be stricter than the algorithm. RFC 5280 §6.1.4(l) doesn't count a "
                 "self-issued intermediate, so the path is valid. An implementation that counts it limits the "
                 "valid paths further, which RFC 5280 §6.2 allows.",
                 "The intermediate that issued the leaf has the name of the one with the constraint, which issued "
                 "it, and another key, as when a CA changes its key.",
                 self_issued(53)),
        unscored(54, "path length constraint of 0 in the authority, above an intermediate",
                 ANCHOR.format("a path length constraint"),
                 "The constraint is in the authority's certificate, which isn't part of the path.",
                 **own_authority(54, path_length=0)),

        reject(60, "leaf with an unknown critical extension", "§6.1.5(f)", ["critical_extension"],
               UNKNOWN_OID, one_intermediate(60, leaf_changes=UNKNOWN_CRITICAL)),
        reject(61, "intermediate with an unknown critical extension", "§6.1.4(o)", ["critical_extension"],
               UNKNOWN_OID, one_intermediate(61, changes=UNKNOWN_CRITICAL)),

        reject(70, "SPIFFE ID outside the permitted URI names", "§6.1.3(b)", ["name_constraints"],
               "The intermediate's name constraints permit only URIs with the host example.com. The leaf's has "
               "example.org." + UNSUPPORTED,
               one_intermediate(70, changes=uri_constraint(permitted="example.com"))),
        reject(71, "SPIFFE ID inside the excluded URI names", "§6.1.3(c)", ["name_constraints"],
               "The intermediate's name constraints exclude URIs with the host example.org, which the leaf's has."
               + UNSUPPORTED,
               one_intermediate(71, changes=uri_constraint(excluded="example.org"))),
        unscored(72, "SPIFFE ID inside the permitted URI names",
                 NO_DUTY + " §4.2 also says that libraries without support for URI name constraints will reject "
                 "such certificates.",
                 "The intermediate's name constraints permit only URIs with the host example.org, which the "
                 "leaf's has.",
                 one_intermediate(72, changes=uri_constraint(permitted="example.org"))),

        reject(80, "chain up to the peer's own root", "§6.1.3(a)(1) and (4)", ["signature", "issuer_name"],
               "The issuer of the leaf is the self-signed root in chain, and authorities doesn't have it. A root "
               "that the peer sends isn't a trust anchor: RFC 5280 §6.1.1(d) trusts an anchor because it was "
               "delivered out of band.",
               own_root(80)),
        reject(81, "missing intermediate", "§6.1.3(a)(1) and (4)", ["signature", "issuer_name"],
               "The intermediate that issued the leaf isn't in chain, and neither the other intermediate nor the "
               "authority issued the leaf. How a validator obtains certificates is outside the scope of RFC 5280 "
               "§6.1, but this operation gives it no others.",
               two_intermediates(81)[::2]),
        unscored(84, "intermediates in reverse order",
                 "This is a question of interoperability that no path validation rule covers. X509-SVID "
                 "doesn't say in which order a peer sends its intermediates, and how a validator obtains the "
                 "sequence of certificates is outside the scope of RFC 5280 §6.1.",
                 "The path is valid with the intermediates in the order of issuance. chain has the one that the "
                 "authority issued before the one that issued the leaf.",
                 [two_intermediates(84)[i] for i in (0, 2, 1)]),

        unscored(90, "intermediate with a SPIFFE ID in another trust domain",
                 "§3.2 only recommends that the issuer's SPIFFE ID be in the leaf's trust domain, and the "
                 "recommendation is for whoever issues certificates. §5.2 says that the signing authority must "
                 "have been authorized to issue the leaf, but not that its SPIFFE ID shows that. A validator that "
                 "checks the ID limits the valid paths further, which RFC 5280 §6.2 allows.",
                 "The intermediate's SPIFFE ID is spiffe://example.com, and the leaf's is "
                 "spiffe://example.org/workload.",
                 one_intermediate(90, changes={"spiffe_id": "spiffe://example.com"}),
                 basis="recommended", clauses=(ISSUER_ID, PATH_VALIDATION)),
    ]


def main(out=OUT):
    manifest = {
        "format": "spiffe-conformance-vectors",
        "format_version": 1,
        "group": "x509-path",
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
