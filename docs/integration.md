# Running the vectors in your test suite

This guide is for writing the adapter that runs spiffe-conformance cases against a SPIFFE implementation, in any language and test framework. It applies to corpus `v0.5.0` and manifest `format_version` 1.

Each group is one manifest, and these rules apply to each manifest on its own, with its own declared operations and report line. The `x509-path` group isn't in a tag yet.

The adapter does four things: it checks the vendored manifest, decides how to treat each case, runs the cases it can, and fails CI only when results change against a list you keep. The [adapter outline](#adapter-outline) at the end puts these together.

## Pin a tag

Corpus versions are git tags, `vMAJOR.MINOR.PATCH`. There are no packages or GitHub Releases. Take the manifests from a tag; `main` isn't a stable reference and can change at any time.

Vendor the manifests you use into your test resources, together with the tag they came from, and read them from there. Don't fetch them at test time. The [quick start](../README.md#quick-start) has the commands to fetch and check a manifest.

If your repository converts line endings, exclude the vendored manifests from it, for example with `spiffe-id.json -text` in `.gitattributes`. The digest check below fails on a converted copy.

## Verify the vendored manifest

Before running any case, the adapter asserts two things in its own language, and fails the run if either doesn't hold:

- the SHA-256 of the manifest file's bytes equals its digest in `vectors/SHA256SUMS` at your tag;
- `format_version` is `1`.

Copy the digest from `SHA256SUMS` at your tag into the adapter. Only the shell check below needs the file, so vendoring it is optional.

The digest check protects against a copy that drifted from the tag: edited, re-encoded, taken from another tag or another file. It doesn't establish where the copy came from, because `SHA256SUMS` comes from the same place. What you trust is the tag you fetched from on GitHub; the digest keeps your copy equal to it.

To check a copy from a shell, set `group` to the manifest's group and run this in the directory that holds the manifest and `SHA256SUMS`. Run it for each manifest you vendor. It fails when either file is missing, when `SHA256SUMS` has no line for the manifest and when the digest doesn't match, with GNU coreutils and on macOS, and it doesn't rely on `pipefail`. Where `sha256sum` isn't available, `shasum -a 256 -c -` works the same way.

```bash
group=spiffe-id
sum=$(grep -E "^[0-9a-f]{64}  $group\.json\$" SHA256SUMS) && printf '%s\n' "$sum" | sha256sum -c -
```

## Version identifiers

| Identifier | Where it lives | What it tells you |
| --- | --- | --- |
| Corpus version | The git tag, such as `v0.5.0` | Which cases and expectations you run. Record it next to the vendored files and in your reports. |
| Format version | `format_version` in each manifest | How to read the file. The adapter asserts it. |
| Specification revision | `spec.commit` and `spec.document_blob` in each manifest | Which text of the specification the clauses quote. |

## Read the manifest

[`schema/vectors.schema.json`](../schema/vectors.schema.json) is the machine-readable contract for `format_version` 1, including what each operation's `value` contains. This section says what each field means to an adapter. Parse the manifest with a JSON parser: it is ASCII and writes non-ASCII characters as `\u` escapes.

Top level:

- `operations`: the operations the cases use, each with a description of its input and its `value`.
- `error_categories`: names for the rules a rejected input breaks, each with the clause that states the rule.
- `spec`: the pinned specification document. In `rule`, `note` and `ambiguity` text, a section number without a document name, such as `§2.1`, is a section of that document. Sections of other documents are written with their name, such as RFC 3986 §3.
- `cases`: the vectors, in no meaningful order.

Operations in the `spiffe-id` group:

| Operation | Input | `value` on accept |
| --- | --- | --- |
| `parse_id` | a SPIFFE ID candidate | `trust_domain` and `path`: the authority and path components exactly as they appear in the input. `path` starts with `/`, or is `""` when the ID has no path. |
| `parse_trust_domain` | a trust domain name candidate | `trust_domain`: the input exactly as given. |

The `x509-svid` group has one operation, described in [The `x509-svid` group](#the-x509-svid-group):

| Operation | Input | `value` on accept |
| --- | --- | --- |
| `validate_svid` | a peer's certificate chain and its trust domain's authorities | none: no case expects `accept` |

The `jwt-svid` group also has one, described in [The `jwt-svid` group](#the-jwt-svid-group):

| Operation | Input | `value` on accept |
| --- | --- | --- |
| `validate_jwt_svid` | a token, the validator's audience and the trust domain's JWT authorities | none: no case expects `accept` |

The `bundle-selection` group has two, described in [The `bundle-selection` group](#the-bundle-selection-group):

| Operation | Input | `value` on accept |
| --- | --- | --- |
| `validate_jwt_with_bundles` | a token, the validator's audience and the JWT bundles of several trust domains | none: no case expects `accept` |
| `validate_x509_with_bundles` | a peer's certificate chain and the X.509 bundles of several trust domains | none: no case expects `accept` |

The `x509-path` group has `validate_svid` again, with the same input. It is described in [The `x509-path` group](#the-x509-path-group).

Case fields:

- `id`: stable for the life of the case, and never reused.
- `operation` and `input`: what to run. In the `spiffe-id` group, `input` is a JSON string. Every string input is valid Unicode, and some contain non-ASCII characters, spaces, a newline or nothing at all. Pass it to the implementation as the string, or as its UTF-8 bytes if that's what the API takes. In the other groups, `input` is an object; see [The `x509-svid` group](#the-x509-svid-group), [The `jwt-svid` group](#the-jwt-svid-group), [The `bundle-selection` group](#the-bundle-selection-group) and [The `x509-path` group](#the-x509-path-group).
- `input_bytes`: the UTF-8 length of `input`, given where the length is what the case tests. It is informative; you don't need to check it.
- `expected`: `accept` or `reject` for a scored case, `null` for an unscored one.
- `value`: present when `expected` is `accept`; what the operation must return.
- `error_category`: present when `expected` is `reject`; the rules the input breaks. It is informative. The specification defines no error kinds, so never compare it with your implementation's errors.
- `basis`: the keyword (MUST, SHOULD or MAY, as `mandatory`, `recommended` or `optional`) of the requirement the case concerns. The SPIFFE-ID, X509-SVID, JWT-SVID and SPIFFE Workload API documents don't incorporate BCP 14 (RFC 2119 and RFC 8174), so the keywords are read in their usual sense. The X.509 cases of the `bundle-selection` group are `mandatory` because §4.6 says that its approach "is required", without the word MUST. `basis` doesn't change how a case is run or classified.
- `clauses`: verbatim quotes from the pinned document, each with its section.
- `rule`: a short summary of what the case tests.
- `note`: context for reading or running the case. It never changes the expected outcome.
- `ambiguity`: present when `expected` is `null`; why the text doesn't settle the outcome.
- `retired`: present when the case was withdrawn, with the reason.

Pass every input to the implementation unmodified. Don't trim it, normalize its case or Unicode form, decode percent-encoding or repair it in any way. Several cases exist to catch exactly that.

## The `x509-svid` group

`validate_svid` authenticates a peer: given the certificate chain the peer presents and the X.509 authorities of its trust domain, it validates the leaf as X509-SVID §5 describes. `input` has:

- `chain`: the peer's certificates, leaf first, each as the base64 of its DER encoding.
- `trust_domain` and `authorities`: the name of the trust domain, and its X.509 authorities in the same encoding as `chain`. Configure them as the only trusted authorities.
- `private_key`: the leaf's private key, as the base64 of an unencrypted DER PKCS #8 structure. Use it only if your adapter has to present the chain in a TLS handshake. It is a public test key: never trust it, or the test authority, outside the test.

Decode the base64 and pass the bytes on as they are.

The group covers the leaf certificate rules: the number of URI SANs, the SPIFFE ID's scheme and path, basic constraints, key usage and extended key usage. It has no cases about path validation, which [the `x509-path` group](#the-x509-path-group) covers, SPIFFE ID syntax or handshake behavior. Every chain is one certificate issued by the one authority, and passes the path validation algorithm of RFC 5280 §6.1 when no certificate policy is required. Every certificate is valid from 2020 to the end of 9999, so the adapter doesn't need to control the clock.

Every scored case expects a rejection. The specification says what a validator must ensure, not that it must accept whatever passes, so cases with a certificate that passes every check are unscored. No case has a `value`: compare only the outcome. Run the [setup check](#check-the-setup-first) before the scored cases.

### Count only rejections by the validation

A rejection counts only if it comes from the implementation's validation of the certificate as an X.509-SVID:

- Turn off checks that aren't part of that validation, such as host name verification.
- If the implementation also takes an authorization policy, allow any SPIFFE ID in these tests. The cases test authentication, not authorization.

If the implementation validates certificates only during a TLS handshake, run one against a test peer that presents `chain` with `private_key`. Use a new connection for each case, with session resumption off, because a resumed session doesn't present the certificate again. A handshake that fails before that validation, for example because the test peer can't load the certificate or the two sides share no protocol version, or after the validation succeeded, isn't a rejection. Classify it by where it failed, as in [Outcomes](#outcomes): `error` inside the implementation's operation, and a test-infrastructure failure outside it.

## The `jwt-svid` group

`validate_jwt_svid` validates a JWT-SVID for an audience, given the JWT authorities of its trust domain, as JWT-SVID §2 to §5 describe. `input` has:

- `token`: the token exactly as received. It may hold characters that no JWT can have. Pass it on unchanged, without trimming it.
- `audience`: the one value the validator identifies with. Configure exactly this value.
- `trust_domain` and `jwt_authorities`: the name of the trust domain, and its JWT authorities as a JWK Set. Configure them as the only trusted authorities. The signing key is a test key that anyone can derive: never trust it outside the test.

The group covers the `alg` header, the `aud` and `exp` claims, the signature, `crit` and the serialization. Only unscored cases test the rules for `kid`, `typ`, headers the document doesn't describe, `nbf` and `sub`. There are no cases about choosing the trust domain's keys, clock leeway or replay protection.

`exp` is the end of 9999, except in V-JSVID-030, which has none, V-JSVID-031, which expired in 2020, and V-JSVID-033, an unscored case where it is a string. So the adapter doesn't need to control the clock.

The conforming token is signed with ES256, so the implementation has to support that algorithm. Don't configure support for the `crit` extension `urn:example:x`: V-JSVID-050 assumes that the validator doesn't understand or support it.

As in the `x509-svid` group, every scored case expects a rejection, no case has a `value`, and the adapter runs a [setup check](#check-the-setup-first) first.

A rejection counts only if it comes from the implementation's validation of the token:

- Loading `jwt_authorities` is the adapter's work, so a failure there isn't a rejection, but a test-infrastructure failure.
- If the implementation also takes an authorization policy, allow any SPIFFE ID in these tests.
- Turn replay protection off, or run each case, the setup check included, without state from earlier ones. Several tokens carry V-JSVID-001's signature, so a validator that has seen it could reject them as replays.

## The `bundle-selection` group

A validator that holds the bundles of several trust domains authenticates an SVID with the bundle of the SVID's own trust domain, as SPIFFE Workload API §4.6 and §6.3 describe. The group has an operation for each kind of SVID, and you can declare either or both:

- `validate_jwt_with_bundles`: `token` and `audience` are as in [the `jwt-svid` group](#the-jwt-svid-group). `bundles` maps the name of each trust domain to its JWT authorities, as a JWK Set.
- `validate_x509_with_bundles`: `chain` and `private_key` are as in [the `x509-svid` group](#the-x509-svid-group). `bundles` maps the name of each trust domain to a list of its X.509 authorities, in the same encoding as `chain`.

In the scored cases, the SVID verifies only with another trust domain's bundle. In some of them, its own trust domain has no bundle. There are no cases about the SPIFFE bundle format, bundle updates or a key shared by two trust domains. As in the other SVID groups, every scored case expects a rejection, no case has a `value`, the adapter doesn't need to control the clock, and it runs a [setup check](#check-the-setup-first) first.

### Leave the choice of bundle to the implementation

Give the implementation every bundle of the case, each with its trust domain, in the form it takes: the Workload API, for example, identifies the trust domain by its SPIFFE ID. The adapter must not choose the bundle, or skip a case because no bundle matches: the case would then test the adapter.

An API that takes only keys or root certificates, without their trust domain, doesn't perform these operations, because its caller chooses the bundle. Leave the operation undeclared for it.

If the implementation takes one bundle per call, call it once with each bundle and its trust domain. Turn replay protection off, or carry no state over from one call to the next: the calls of a case present the same token, so a validator that remembers it could reject the later ones as replays. When all the calls have ended, combine their results into the case's one outcome:

1. `error` if any call ends in an error;
2. otherwise, accepted if any call accepts;
3. otherwise, rejected.

### What counts as a rejection

The rules of the [`x509-svid`](#count-only-rejections-by-the-validation) and [`jwt-svid`](#the-jwt-svid-group) groups apply, including those on handshakes, authorization policies and replay protection, except that:

- a documented result that says there is no bundle for the SVID's trust domain is a rejection;
- the bundles are part of the operation's input, so if the implementation refuses to load one, the outcome is `error`, not a rejection or a test-infrastructure failure. V-BNDL-014 has a JWK Set with an empty `keys` array, which is valid: RFC 7517 §5 sets no minimum number of keys.

An implementation can reject a case for another reason than the trust domain, such as an unknown `kid` in V-BNDL-010. That passes the case, so a pass doesn't show how the implementation chose the bundle.

## The `x509-path` group

This group has the operation of [the `x509-svid` group](#the-x509-svid-group), `validate_svid`, with the same `input`, and tests another part of it: the validation of the path from the leaf to an authority, which X509-SVID §5.1 bases on RFC 5280. Here `chain` can also hold intermediates.

The group covers signatures, issuer names, validity periods, issuers that may not sign certificates, path length constraints, unknown critical extensions, URI name constraints, and chains that don't lead to an authority. Every leaf passes the checks of X509-SVID §5.2. There are no cases about DNS name constraints, certificate policies, revocation, alternative paths, limits on algorithms or chain length, or handshake behavior.

As in the other SVID groups, every scored case expects a rejection, no case has a `value`, and the adapter runs a [setup check](#check-the-setup-first) first. Every certificate is valid from 2020 to the end of 9999, except in V-XPATH-030 to V-XPATH-034, where one expired in February 2020 or is valid only from 9999. So the adapter doesn't need to control the clock.

Don't configure support for the critical extension 1.3.6.1.4.1.32473.1: V-XPATH-060 and V-XPATH-061 assume that the validator doesn't recognize it.

A validator that doesn't support URI name constraints passes V-XPATH-070 and V-XPATH-071, because it has to reject every path with a critical extension it can't process. A pass doesn't show that it evaluated the constraint.

### Run each case on its own

Give the implementation only the case's own `chain` and `authorities`, and carry nothing over from one case to the next: no certificates, sessions or validation results. If the implementation can also take certificates from elsewhere, such as the system's trust store or the network, turn that off.

If you can't stop the implementation from remembering intermediates, you can still run the group: the cases are built so that one from another case can't change an outcome.

### Rejections during path validation

The rules in [Count only rejections by the validation](#count-only-rejections-by-the-validation) apply. If the implementation validates certificates during a TLS handshake, the chain validation by its TLS library, as the implementation configures it, is part of the operation, so a rejection there counts. The test peer has to send the certificates of `chain` exactly as given, in the same order and with none added or left out.

## Check the setup first

An adapter or an implementation that refuses every input would pass every scored case of a group that expects only rejections. Before the scored cases of these groups, run the group's setup cases for each operation you declare, once each:

| Group | Operation | Setup cases |
| --- | --- | --- |
| `x509-svid` | `validate_svid` | V-XSVID-001, the conforming leaf |
| `jwt-svid` | `validate_jwt_svid` | V-JSVID-001, the conforming token |
| `bundle-selection` | `validate_jwt_with_bundles` | V-BNDL-001 and V-BNDL-002, a token for each trust domain |
| `bundle-selection` | `validate_x509_with_bundles` | V-BNDL-050 and V-BNDL-051, a leaf for each trust domain |
| `x509-path` | `validate_svid` | V-XPATH-001 and V-XPATH-002, paths with one and two intermediates |

Where there are two, run both. With only one, an adapter that failed to load the other bundle, or to pass on more than one intermediate, would pass cases for the wrong reason. The setup cases are the only exceptions to not running unscored cases. They stay unscored, and are counted as unscored.

If any outcome isn't accepted, the rejections prove nothing. Fail the run as an adapter or test-infrastructure failure, without counts, as in [Report results](#report-results). It says nothing about the implementation's conformance, because the specification doesn't oblige a validator to accept a setup case. If your validator is stricter on purpose, configure it to accept the setup cases for these tests. Until it does, don't declare the operation for that group.

## Classify each case

Every case ends up in exactly one class. Apply these rules in order and stop at the first that matches:

1. The case has `retired`: skip it. It isn't counted anywhere.
2. Your adapter doesn't declare the case's operation: the case is **unsupported**. Don't run it.
3. `expected` is `null`: the case is **unscored**. Don't run it. The exceptions are the setup cases, which an adapter runs once as a [setup check](#check-the-setup-first); they are still unscored.
4. Otherwise, run it. The case is scored, and the result is one of:
   - **passed**: the outcome matches `expected`, as defined in [Outcomes](#outcomes);
   - **known failure**: it doesn't match, and your [known-failure list](#known-failures) has the case with the same observed outcome;
   - **unexpected failure**: it doesn't match, and the case isn't on the list or is listed with a different outcome.

Declare the operations your adapter runs as an explicit list in the adapter, not by detecting what the implementation offers at run time. A declared operation that stops working then fails CI instead of quietly turning its cases into unsupported ones. Every declared operation must be a key of the manifest's `operations`; check that before running anything, so a misspelled name can't turn every case into an unsupported one.

For example, V-SID-110 runs `parse_trust_domain` on `Example.org` with `expected: null`. An adapter that declares `parse_trust_domain` classifies it as unscored, by rule 3. An adapter that declares only `parse_id` classifies it as unsupported, by rule 2, along with the six scored `parse_trust_domain` cases, V-SID-100 to V-SID-105. Neither adapter runs it.

## Outcomes

Running a case calls the implementation's operation once, except for implementations that take [one bundle per call](#leave-the-choice-of-bundle-to-the-implementation), and gives one observed outcome:

- **accepted**: the operation succeeded. Build `value` from what it returned, if the operation defines one.
- **rejected**: the implementation's documented result for invalid input: an error value, a specific exception type or a status code. Nothing else is a rejection.
- **error**: anything else that happens inside the implementation's operation: a crash, a panic, an undocumented or unrelated exception, or a timeout. It is never a rejection.

A failure outside the implementation's operation isn't an outcome of the case. An adapter defect (for example, an exception while building `value` or reading the manifest) or a test-infrastructure failure fails the run, and it can't be a known failure. Keep the implementation call apart from the rest of the adapter, so only what that call does can become `error`.

A case expecting `reject` passes only when the outcome is rejected. A case expecting `accept` passes only when the outcome is accepted and `value` equals the case's `value` key for key: the same keys, none missing and none extra, and exactly equal strings, with no case folding or normalization.

When a scored case doesn't pass, its failure is one of these portable outcomes, which the known-failure list uses:

| Expected | Observed | Failure outcome |
| --- | --- | --- |
| `reject` | accepted | `accepted` |
| `accept` | rejected | `rejected` |
| `accept` | accepted, different `value` | `wrong value` |
| either | error | `error` |

Run each implementation call under your test framework's timeout, so a call that hangs ends as an error.

## Known failures

Keep a known-failure list next to the adapter, in whatever format suits your test suite. Each entry has:

- the case ID;
- the failure outcome: `accepted`, `rejected`, `wrong value` or `error`;
- a link to a public issue that tracks it, usually in your own project.

Don't put exception types, error messages or other implementation details in the list. A listed case that fails with a different outcome than the one listed is an unexpected failure.

## What fails CI

The adapter fails the test run when any of these is true:

- the vendored manifest fails [verification](#verify-the-vendored-manifest): its digest doesn't match, or `format_version` isn't `1`. The run stops before any case runs;
- a declared operation isn't a key of the manifest's `operations`. The run stops before any case runs;
- the [setup check](#check-the-setup-first) fails: a setup case of a declared operation isn't accepted. The run stops before any scored case runs;
- the run executes no scored case;
- the adapter or the test infrastructure fails, rather than the implementation: see [Outcomes](#outcomes);
- a scored case is an unexpected failure;
- a listed known failure now passes: remove it from the list;
- a listed ID isn't a live scored case of a declared operation: it matches no case, or a retired case, an unscored case or a case whose operation you don't declare. Remove or update the entry;
- a declared operation is unavailable: every scored case of that operation ended in `error`. This holds whether or not those cases are on the known-failure list, so listing errors can't hide a lost operation.

Nothing else fails CI. A green run means nothing changed against your known-failure list and your declared operations; it doesn't mean that every scored case passes.

## Report results

If the run failed because of an adapter defect or a test-infrastructure failure (see [Outcomes](#outcomes)), it has no valid counts: report it as failed and don't report counts, even when your framework runs one test per case and continues after the failed test. Otherwise, report results against the corpus version and the operations you declare, with these counts. Every case that isn't retired is in exactly one of them:

- **passed**, **known failures** and **unexpected failures**: scored cases of declared operations, by result. Together they are the scored cases run, the denominator for "passed".
- **unscored**: cases of declared operations with `expected: null`.
- **unsupported**: cases of operations you don't declare, scored or not. Also say how many of them are scored, since those are expectations your results don't cover.

For example, for `v0.5.0` with both operations declared, and with only `parse_id` declared:

```text
spiffe-conformance v0.5.0 spiffe-id, operations parse_id and parse_trust_domain: 53 of 55 scored cases passed (2 known failures, 0 unexpected failures); 4 unscored; 0 unsupported
spiffe-conformance v0.5.0 spiffe-id, operation parse_id: 47 of 49 scored cases passed (2 known failures, 0 unexpected failures); 3 unscored; 7 unsupported, 6 of them scored
```

The counts describe what you ran. They aren't a verdict on the implementation: passing every scored case doesn't establish compliance with the SPIFFE specifications, which this corpus covers only in part, and an unsupported operation isn't noncompliance, since the specifications don't require a standalone operation for each one here. Report CI status separately from the counts.

## Disputed expectations

If you believe a scored expectation is wrong, open an issue on this repository with the case ID and the clause that supports your reading. Until it is decided, the case counts like any other.

When the maintainer confirms an error, the issue gets the `erratum` label and stays open until a tag corrects the case. Meanwhile you can list the case as a known failure, citing that issue. Check the [open errata](https://github.com/maxlambrecht/spiffe-conformance/issues?q=is%3Aissue+is%3Aopen+label%3Aerratum) when you add a known failure.

The correction keeps the case ID and ships in a tag chosen by the [versioning rules](#versioning). Its CHANGELOG line names the case, the old and new expectation, and the clause.

## Upgrade to a new tag

1. Read the [CHANGELOG](../CHANGELOG.md) entries between your tag and the new one.
2. Vendor the manifests from the new tag, check them as in [Verify the vendored manifest](#verify-the-vendored-manifest), and update the tag recorded next to them, the expected digests in the adapter and the corpus version in its reports. If `format_version` changed, update the adapter for the new format first.
3. Reconcile the known-failure list with the new manifest: remove or update the entries that no longer match a case you run, as in [What fails CI](#what-fails-ci), and review entries for cases whose expectation or `value` the CHANGELOG says changed.
4. Run the adapter, then update the list: remove cases that now pass, and add new failures with their issues.

[Versioning](#versioning) says what each kind of tag can change in your results.

## Versioning

Tags are the only release mechanism. Documentation-only changes get no tag, so the documentation on `main` can be newer than the latest tag. These rules apply from `v0.1.0`, and the first MAJOR change is `v1.0.0`.

| Level | What it can change | Effect on your results |
| --- | --- | --- |
| PATCH | Compatible manifest corrections that preserve scoring. | None in your scored results or CI status, with an unchanged adapter and known-failure list. Prose, clauses, error categories and other informative fields may change. |
| MINOR | Additional scored cases, including previously unscored cases becoming scored. | New scored cases may fail. Results of existing scored cases don't change. |
| MAJOR | Changes to existing scored expectations, expected values or normative basis, retirement of scored cases, or incompatible format changes. | Anything: an expectation or `value` you met may change, a scored case may be retired, and the manifest format may change. |

A move of a manifest's specification pin that leaves every cited clause unchanged is a PATCH. Otherwise, the rules above apply to the cases whose cited text changed.

## Adapter outline

A pseudocode fragment of the rules above, for an adapter that declares only `parse_id`. `sdk.parse_spiffe_id` and `sdk.InvalidSpiffeIdError` stand for your implementation's parser and its documented invalid-input error. The fragment leaves out how your framework reports one test per case and applies its timeout; a timeout of the implementation call must end as `error`. `require` fails the whole run at once; entries in `regressions` fail it after the report.

```text
CORPUS     = "v0.5.0"
MANIFEST   = "testdata/spiffe-conformance/spiffe-id.json"     # vendored from CORPUS
SHA256     = "<digest of spiffe-id.json in vectors/SHA256SUMS at CORPUS>"
OPERATIONS = { "parse_id": run_parse_id }                    # declared operations
KNOWN_FAILURES = {
    "V-SID-062": { outcome: "accepted", issue: "https://github.com/<owner>/<repo>/issues/<n>" },
}

function run_parse_id(input):
    try:
        id = sdk.parse_spiffe_id(input)                      # the only implementation call; input exactly as given
    catch sdk.InvalidSpiffeIdError:                          # documented invalid-input result only
        return { outcome: "rejected" }
    catch anything:                                          # any other exception, panic or timeout in the call
        return { outcome: "error" }
    # Outside the try: an exception here is an adapter defect and fails the run.
    return { outcome: "accepted",
             value: { "trust_domain": id.trust_domain_name, "path": id.path } }

function observe(case):
    return OPERATIONS[case.operation](case.input)            # under the framework's timeout; doesn't catch

function failure(case, observed):                            # none if the case passed
    if case.expected == "reject":
        return none if observed.outcome == "rejected" else observed.outcome
    if observed.outcome != "accepted":
        return observed.outcome                              # "rejected" or "error"
    return none if observed.value == case.value else "wrong value"   # same keys, exact strings

bytes = read_file_bytes(MANIFEST)
require sha256_hex(bytes) == SHA256
manifest = parse_json(bytes)
require manifest.format_version == 1
for op in OPERATIONS:
    require op in manifest.operations
# An adapter for a group with setup cases runs its setup check here: each of them must be accepted.

live = { case.id: case for case in manifest.cases if "retired" not in case }
regressions = []
for id in KNOWN_FAILURES:
    if id not in live or live[id].expected == null or live[id].operation not in OPERATIONS:
        regressions.append(id + " is listed but isn't a live scored case of a declared operation")

counts = { passed: 0, known: 0, unexpected: 0, unscored: 0, unsupported: 0, unsupported_scored: 0 }
scored_run = { op: 0 for op in OPERATIONS }
errors = { op: 0 for op in OPERATIONS }
for case in live.values():
    if case.operation not in OPERATIONS:
        counts.unsupported += 1
        if case.expected != null: counts.unsupported_scored += 1
        continue
    if case.expected == null:
        counts.unscored += 1
        continue
    result = failure(case, observe(case))
    scored_run[case.operation] += 1
    if result == "error": errors[case.operation] += 1
    listed = KNOWN_FAILURES.get(case.id)
    if result == none:
        counts.passed += 1
        if listed: regressions.append(case.id + " now passes; remove it from KNOWN_FAILURES")
    else if listed and listed.outcome == result:
        counts.known += 1
    else:
        counts.unexpected += 1
        regressions.append(case.id + ": " + result)

if sum(scored_run.values()) == 0:
    regressions.append("no scored case ran")
for op in OPERATIONS:
    if scored_run[op] > 0 and errors[op] == scored_run[op]:
        regressions.append(op + " is unavailable: every scored case ended in error")

print report line for CORPUS, manifest.group, OPERATIONS and counts
require regressions is empty
```
