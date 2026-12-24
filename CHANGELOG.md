# Changelog

## Unreleased

- `x509-path`: Add a group of 28 cases, V-XPATH-001 to V-XPATH-090, for the operation `validate_svid`: what a validator rejects when it validates the certification path of a peer's X.509-SVID. 20 cases are scored, all expecting a rejection, for faults in signatures, names, validity, issuers that may not sign certificates, path length, critical extensions, URI name constraints and the chain itself. 8 are unscored, among them the two setup cases, because the path is valid and the text doesn't oblige a validator to accept it. The clauses quote X509-SVID at spiffe@14c9d4ff5094a8a6bd1613136bba3d4e46a799f7, which requires RFC 5280 path validation. An adapter for `x509-svid` can run this group with the same operation, after a [setup check](docs/integration.md#check-the-setup-first) with this group's own cases, and must [run each case on its own](docs/integration.md#run-each-case-on-its-own). In this group, a rejection by the TLS library's chain validation [counts](docs/integration.md#rejections-during-path-validation), so an adapter that validates during a handshake must not record it as `error`. Adapters for the other groups aren't affected.

## v0.5.0

- `bundle-selection`: Add a group of 19 cases, V-BNDL-001 to V-BNDL-066, for the new operations `validate_jwt_with_bundles` and `validate_x509_with_bundles`: a validator that holds the bundles of several trust domains must reject an SVID that verifies only with another trust domain's bundle. 15 are scored, all expecting a rejection. The 4 controls, whose SVID verifies with its own trust domain's bundle, are unscored, because the text doesn't oblige a validator to accept. The clauses quote SPIFFE Workload API at spiffe@14c9d4ff5094a8a6bd1613136bba3d4e46a799f7. Adapters for this group need a [setup check](docs/integration.md#check-the-setup-first) with both controls of each operation, and must [leave the choice of bundle to the implementation](docs/integration.md#leave-the-choice-of-bundle-to-the-implementation). Adapters for the other groups aren't affected.

## v0.4.0

- `jwt-svid`: Add a group of 34 cases, V-JSVID-001 to V-JSVID-071, for the new operation `validate_jwt_svid`: what a validator rejects when it validates a JWT-SVID for an audience, given its trust domain's JWT authorities. 25 are scored, all expecting a rejection. 9 are unscored, among them the conforming token, because the text doesn't settle the outcome or doesn't oblige a validator to accept. The clauses quote JWT-SVID at spiffe@14c9d4ff5094a8a6bd1613136bba3d4e46a799f7. Adapters for this group need a [setup check](docs/integration.md#check-the-setup-first), like those for `x509-svid`. Adapters for the other groups aren't affected.

## v0.3.0

- `x509-svid`: Add a group of 26 cases, V-XSVID-001 to V-XSVID-070, for the new operation `validate_svid`: the leaf certificate rules a validator applies when it authenticates a peer's X.509-SVID. 14 are scored, all expecting a rejection. 12 are unscored, among them the conforming leaf, because the text doesn't settle the outcome or doesn't oblige a validator to accept. The clauses quote X509-SVID at spiffe@14c9d4ff5094a8a6bd1613136bba3d4e46a799f7. Adapters for this group need the setup check described in [The `x509-svid` group](docs/integration.md#the-x509-svid-group). Adapters for `spiffe-id` aren't affected.
- The upgrade steps in the integration guide now include updating the recorded tag and the corpus version in reports, not only the digest.

## v0.2.0

- `spiffe-id`: Add V-SID-067, a scored `parse_id` case: `spiffe://example.org/x@y` must be rejected, because §2.2 doesn't allow `@` in a path segment. Existing cases are unchanged. The group now has 59 cases, 55 of them scored.

## v0.1.1

- `spiffe-id`: The operation descriptions and case prose are rewritten. No case's input, expected outcome, `value`, `basis` or clauses changed. `parse_trust_domain` no longer makes the §2.3 255-byte maximum an acceptance condition; no case tests a longer name, and whether one must be rejected isn't settled.
- Add a [guide for running the vectors](docs/integration.md): how an adapter classifies cases, records known failures and fails CI. It replaces the v0.1.0 README's guidance, whose `sha256sum -c --ignore-missing` check passes on macOS when the manifest is missing.
- Known-failure entries now record the failure outcome (`accepted`, `rejected`, `wrong value` or `error`). Migration: run your adapter once against v0.1.1 and record what each listed case does.
- Confirmed errors in expected outcomes are tracked as issues labeled `erratum`; `ERRATA.md` is removed.

## v0.1.0

- `spiffe-id`: 58 cases, V-SID-001 to V-SID-110, for the operations `parse_id` and `parse_trust_domain`. 54 are scored, and 4 are unscored because the text is ambiguous. The clauses quote SPIFFE-ID at spiffe@14c9d4ff5094a8a6bd1613136bba3d4e46a799f7. Manifest SHA-256 `052e849f5e7457e294eb86d2ac3ca47b795f9f7faa47914f1b8dbb6168ab1d6b`.
