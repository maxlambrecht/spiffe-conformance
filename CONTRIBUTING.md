# Contributing

New cases, corrections to existing ones and reports of unclear specification text are all welcome. Open an issue first if you're unsure whether something belongs here.

## What belongs here

A case tests a requirement of the pinned SPIFFE specifications, or of a standard they incorporate, such as RFC 3986 for SPIFFE IDs, RFC 5280 for X.509-SVIDs or RFC 7519 for JWT-SVIDs. These don't belong here, and stay in each implementation's own tests:

- implementation policy and hardening beyond what the specification requires;
- API conventions, such as error types, messages or how an ID is rendered;
- in the `spiffe-id` group, rules that depend on where an ID is used, such as SVID validation;
- in the `x509-svid` group, path validation (see `x509-path`), SPIFFE ID syntax and handshake behavior;
- in the `jwt-svid` group, choosing the trust domain's keys, clock leeway and replay protection;
- in the `bundle-selection` group, the SPIFFE bundle format, bundle updates and keys shared by trust domains;
- in the `x509-path` group, DNS name constraints, certificate policies, revocation, alternative paths, limits on algorithms or chain length, and handshake behavior.

## Writing a case

1. Find the requirement in the pinned document (`spec.commit` and `spec.document` in the manifest) and quote it verbatim in `clauses`, with the number of the section whose own text contains it, not one of its subsections.
2. Derive the expected outcome from the text alone. Don't consult or run any implementation to decide it, go-spiffe included. For an `accept`, derive `value` the same way. For a `reject`, list the rules the input breaks in `error_category`, adding a category with its clause if none fits.
3. If the text doesn't settle the outcome, set `expected` to `null` and explain the competing readings in `ambiguity`. Don't resolve it in the case. An unsettled outcome is worth raising with the [SPIFFE specification](https://github.com/spiffe/spiffe) too.
4. Write `rule` as a short phrase saying what the case tests. Use `note` for reasoning a reader needs, such as how RFC 3986 splits the input. In prose, `§2.1` means a section of the pinned document; name the document for any other section, such as RFC 3986 §3.

The [schema](schema/vectors.schema.json) defines every field, and [Read the manifest](docs/integration.md#read-the-manifest) explains how adapters use them.

### Case IDs and changes to existing cases

- IDs are `V-SID-NNN` in the `spiffe-id` group, `V-XSVID-NNN` in the `x509-svid` group, `V-JSVID-NNN` in the `jwt-svid` group, `V-BNDL-NNN` in the `bundle-selection` group and `V-XPATH-NNN` in the `x509-path` group. Cases are numbered in blocks by topic, for example V-SID-040 to V-SID-043 for queries and fragments. Use the next free number in the block your case belongs to, or start a new block.
- IDs are never reused, including those of retired cases.
- A case's `input` and `operation` never change. A different input or operation is a new case with a new ID.
- A case is never deleted. To withdraw one, set `retired` to the reason; it stays in the manifest so its ID isn't reused.

### Manifest format

Keep the manifest ASCII JSON with two-space indentation, as Python's `json.dumps(manifest, indent=2)` writes it, with non-ASCII characters as `\u` escapes. When you change a manifest, update its line in `vectors/SHA256SUMS`:

```bash
(cd vectors && sha256sum *.json > SHA256SUMS)
```

Add a line to the CHANGELOG for anything a consumer would notice, naming the cases.

### Regenerate a generated manifest

Every manifest except `spiffe-id.json` is generated. Don't edit those: change the group's generator in `tools/`, regenerate the manifest and update `SHA256SUMS`. The generators need `cryptography==51.0.1`, the version CI uses to regenerate the manifests and compare them byte for byte:

```bash
python3 -m pip install "cryptography==51.0.1"
python3 tools/generate_x509_svid.py
python3 tools/generate_jwt_svid.py
python3 tools/generate_bundle_selection.py
python3 tools/generate_x509_path.py
(cd vectors && sha256sum *.json > SHA256SUMS)
```

In the `x509-svid` group, a new certificate differs from the conforming leaf, V-XSVID-001, only in what its case tests, and its chain passes the path validation algorithm of RFC 5280 §6.1 when no certificate policy is required. A new token differs from the conforming token, V-JSVID-001, only in what its case tests, and has a valid signature unless its case is about `alg`, the signature or the serialization. In the `bundle-selection` group, an SVID passes every other check that its specification requires of a validator, and verifies with an authority in one of its case's bundles. The SPIFFE ID of an X.509 leaf's issuer is in the leaf's trust domain, as X509-SVID §3.2 recommends, except in V-BNDL-060 to V-BNDL-062 and V-XPATH-090.

In the `x509-path` group, every leaf passes the checks of X509-SVID §5.2, and:

- A scored case has one fault, and with only that repaired, its path passes the algorithm of RFC 5280 §6.1. V-XPATH-044, whose issuer is a workload's SVID, fails two steps for that one mistake, and so do V-XPATH-080 and V-XPATH-081, where nothing links the leaf to an authority. The note begins with the steps that fail.
- A case has its own intermediates, by name and key, and its own authority where that differs from the group's. No certificate in the corpus may give a case a path to its authorities that its own `chain` doesn't give, so that a validator that remembers intermediates gets the same answers in any order.
- The authority key identifier is always that of the key that should have signed the certificate. Otherwise a validator could reject a case such as V-XPATH-010 before it reaches the signature.

The generators derive their private keys from fixed labels, so anyone can compute them, and `x509-svid.json`, `bundle-selection.json` and `x509-path.json` contain the leaf's. Never trust them outside a test.

## Checking locally

The checker needs Python 3.10 or newer, git, `jsonschema==4.26.0` and a clone of [spiffe/spiffe](https://github.com/spiffe/spiffe) that contains the pinned commit. Run these from the repository root:

```bash
python3 -m pip install "jsonschema==4.26.0"
git clone https://github.com/spiffe/spiffe ../spiffe
python3 -m unittest discover -s tools
python3 tools/check.py --spiffe-repo ../spiffe --since-release
```

`check.py` validates each manifest against the schema, checks every quote against the pinned document and the digests in `SHA256SUMS`, and compares the cases with a release tag. Its docstring describes every check. CI runs the same commands, and also [regenerates the generated manifests](#regenerate-a-generated-manifest).

`--since-release` compares with the highest release tag reachable from the parent of `HEAD`, and prints `Comparing with <tag>, the previous release.` If it finds none, for example in a clone without tags, it prints `No release tag before HEAD; checking without a comparison.` and the comparison doesn't run. Check that line. When it doesn't name the release you mean, for example because your changes are uncommitted on a checkout of the latest tag, name the tag instead:

```bash
python3 tools/check.py --spiffe-repo ../spiffe --since v0.6.0
```

## Preparing a release

Before tagging, run the check with the previous release and the version you're preparing:

```bash
python3 tools/check.py --spiffe-repo ../spiffe --since v0.6.0 --release v0.7.0
```

It fails when a change needs a higher level than that version by the [versioning rules](docs/integration.md#versioning). It also lists the changes those rules don't settle, such as an added unscored case or a schema change. Decide those before tagging.

## Corrections

If you think an expected outcome is wrong, open an issue with the case ID, the clause and your reasoning. A confirmed error gets the `erratum` label until a tag corrects it, and the [versioning rules](docs/integration.md#versioning) decide which kind of tag that is.

## Pull requests

Keep a pull request to one commit, signed off with `git commit -s`. The DCO check is enforced.

## Security

The corpus is test data. If running the cases shows a vulnerability in a SPIFFE implementation, report it to that project through its own security process first.
