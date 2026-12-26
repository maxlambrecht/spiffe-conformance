"""Tests for tools/check.py.

Run from the repository root:

    python3 -m unittest discover -s tools

Each test builds a small corpus and a throwaway specification repository in a
temporary directory, so the tests need git and jsonschema but no network and
no SPIFFE checkout.
"""

import base64
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock

import check

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = os.path.join(REPO, "schema", "vectors.schema.json")
DOCUMENT = "standards/TEST.md"

SPEC_V1 = """\
# Test specification

## 1. Introduction

This section is not normative.

## 2. Identity

```spiffe://trust-domain/path```

An identity MUST use the scheme `spiffe` and
nothing else.

### 2.1. Trust Domain

The trust domain MUST contain only lowercase letters and dots.

### 2.2. Path

```
# an example, not a heading
spiffe://example.org/a
```

The path MUST NOT end with a slash character.
"""

# The second commit changes only text that no fixture case cites.
SPEC_V2 = SPEC_V1.replace("This section is not normative.", "This section is informative.")

SCHEME = "An identity MUST use the scheme `spiffe` and nothing else."
TD_CHAR = "The trust domain MUST contain only lowercase letters and dots."
TRAILING = "The path MUST NOT end with a slash character."

GIT_ENV = {
    **os.environ,
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.invalid",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.invalid",
}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, check=True,
                          capture_output=True, text=True).stdout.strip()


SPEC_REPO = None
SPEC_DIR = None
COMMIT_1 = BLOB_1 = COMMIT_2 = BLOB_2 = None


def setUpModule():
    global SPEC_DIR, SPEC_REPO, COMMIT_1, BLOB_1, COMMIT_2, BLOB_2
    # Stop git from looking for a repository above the temporary directory, so a
    # directory that isn't a repository behaves the same wherever TMPDIR is.
    tmp = tempfile.gettempdir()
    os.environ["GIT_CEILING_DIRECTORIES"] = os.pathsep.join({tmp, os.path.realpath(tmp)})
    SPEC_DIR = tempfile.mkdtemp()
    SPEC_REPO = os.path.join(SPEC_DIR, "spec")
    os.makedirs(os.path.join(SPEC_REPO, "standards"))
    git(SPEC_REPO, "init", "--quiet")
    for text in (SPEC_V1, SPEC_V2):
        with open(os.path.join(SPEC_REPO, DOCUMENT), "w") as f:
            f.write(text)
        git(SPEC_REPO, "add", DOCUMENT)
        git(SPEC_REPO, "commit", "--quiet", "-m", "spec")
        commit = git(SPEC_REPO, "rev-parse", "HEAD")
        blob = git(SPEC_REPO, "rev-parse", f"HEAD:{DOCUMENT}")
        if COMMIT_1 is None:
            COMMIT_1, BLOB_1 = commit, blob
        else:
            COMMIT_2, BLOB_2 = commit, blob


def tearDownModule():
    shutil.rmtree(SPEC_DIR)
    os.environ.pop("GIT_CEILING_DIRECTORIES")


def clause(section, text):
    return {"section": section, "text": text}


def b64(data):
    return base64.b64encode(data).decode()


def sample_manifest(group="sample", prefix="V-TST"):
    return {
        "format": "spiffe-conformance-vectors",
        "format_version": 1,
        "group": group,
        "spec": {
            "repository": "https://github.com/spiffe/spiffe",
            "commit": COMMIT_1,
            "document": DOCUMENT,
            "document_blob": BLOB_1,
        },
        "operations": {
            "parse_id": "Input: a string. value: the trust domain and the path. §2",
            "parse_trust_domain": "Input: a string. value: the trust domain.",
        },
        "error_categories": {
            "scheme": clause("2", "An identity MUST use the scheme `spiffe`"),
            "trust_domain_char": clause("2.1", TD_CHAR),
            "path_trailing_slash": clause("2.2", TRAILING),
        },
        "cases": [
            {
                "id": f"{prefix}-001",
                "operation": "parse_id",
                "input": "spiffe://example.org/a",
                "expected": "accept",
                "value": {"trust_domain": "example.org", "path": "/a"},
                "basis": "mandatory",
                "clauses": [clause("2.1", TD_CHAR)],
                "rule": "valid ID",
            },
            {
                "id": f"{prefix}-002",
                "operation": "parse_id",
                "input": "SPIFFE://example.org",
                "input_bytes": 20,
                "expected": "accept",
                "value": {"trust_domain": "example.org", "path": ""},
                "basis": "mandatory",
                "clauses": [clause("2", SCHEME)],
                "rule": "scheme case and empty path",
            },
            {
                "id": f"{prefix}-003",
                "operation": "parse_id",
                "input": "http://example.org/a",
                "expected": "reject",
                "error_category": ["scheme"],
                "basis": "mandatory",
                "clauses": [clause("2", SCHEME)],
                "rule": "wrong scheme",
            },
            {
                "id": f"{prefix}-004",
                "operation": "parse_id",
                "input": "spiffe://example.org/a/",
                "expected": "reject",
                "error_category": ["path_trailing_slash"],
                "basis": "mandatory",
                "clauses": [clause("2.2", TRAILING)],
                "rule": "trailing slash",
            },
            {
                "id": f"{prefix}-005",
                "operation": "parse_id",
                "input": "spiffe://example.org/café",
                "input_bytes": 26,
                "expected": None,
                "ambiguity": "the text does not settle this",
                "basis": "mandatory",
                "clauses": [clause("2.2", TRAILING)],
                "rule": "unscored",
            },
            {
                "id": f"{prefix}-006",
                "operation": "parse_trust_domain",
                "input": "example.org",
                "expected": "accept",
                "value": {"trust_domain": "example.org"},
                "basis": "mandatory",
                "clauses": [clause("2.1", TD_CHAR)],
                "rule": "valid trust domain",
            },
            {
                "id": f"{prefix}-007",
                "operation": "parse_trust_domain",
                "input": "ex ample.org",
                "expected": "reject",
                "error_category": ["trust_domain_char"],
                "basis": "mandatory",
                "clauses": [clause("2.1", TD_CHAR)],
                "rule": "space in trust domain",
            },
            {
                "id": f"{prefix}-008",
                "operation": "parse_id",
                "input": "spiffe://example.org/b/",
                "expected": "reject",
                "error_category": ["path_trailing_slash"],
                "basis": "mandatory",
                "clauses": [clause("2.2", TRAILING)],
                "rule": "trailing slash",
                "retired": "duplicate of the trailing slash case",
            },
        ],
    }


class CheckTestCase(unittest.TestCase):
    """A valid corpus in a temporary directory, and helpers to break it."""

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root)
        os.makedirs(os.path.join(self.root, "schema"))
        os.makedirs(os.path.join(self.root, "vectors"))
        shutil.copy(SCHEMA, os.path.join(self.root, "schema", "vectors.schema.json"))
        self.write_manifest("sample", sample_manifest())

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def write_manifest(self, name, manifest, resum=True):
        self.write_text(f"vectors/{name}.json",
                        json.dumps(manifest, indent=2, ensure_ascii=True) + "\n", resum)

    def write_text(self, rel, text, resum=True):
        with open(self.path(rel), "w", encoding="utf-8", newline="") as f:
            f.write(text)
        if resum:
            self.resum()

    def read_text(self, rel):
        with open(self.path(rel), encoding="utf-8", newline="") as f:
            return f.read()

    def resum(self):
        lines = []
        for name in sorted(os.listdir(self.path("vectors"))):
            if name.endswith(".json"):
                with open(self.path("vectors", name), "rb") as f:
                    lines.append(f"{hashlib.sha256(f.read()).hexdigest()}  {name}\n")
        with open(self.path("vectors", "SHA256SUMS"), "w") as f:
            f.writelines(lines)

    def manifest(self, name="sample"):
        with open(self.path("vectors", f"{name}.json")) as f:
            return json.load(f)

    def edit(self, fn, name="sample"):
        m = self.manifest(name)
        fn(m)
        self.write_manifest(name, m)

    def edit_case(self, cid, fn, name="sample"):
        def apply(m):
            fn(next(c for c in m["cases"] if c["id"] == cid))
        self.edit(apply, name)

    def edit_schema(self, fn):
        p = self.path("schema", "vectors.schema.json")
        with open(p) as f:
            s = json.load(f)
        fn(s)
        with open(p, "w") as f:
            json.dump(s, f, indent=2)

    def add_case(self, **fields):
        case = {
            "id": "V-TST-009",
            "operation": "parse_id",
            "input": "spiffe://example.org/c",
            "expected": "accept",
            "value": {"trust_domain": "example.org", "path": "/c"},
            "basis": "mandatory",
            "clauses": [clause("2.1", TD_CHAR)],
            "rule": "another valid ID",
        }
        case.update(fields)
        self.edit(lambda m: m["cases"].append(case))

    def add_twin(self, cid, name="sample", **fields):
        """Add V-TST-009, a copy of case cid with the given fields. None drops a field."""
        twin = {**next(c for c in self.manifest(name)["cases"] if c["id"] == cid),
                "id": "V-TST-009", **fields}
        self.edit(lambda m: m["cases"].append(
            {k: v for k, v in twin.items() if v is not None or k == "expected"}), name)

    def add_bundle_operation(self, then=None, value=None, input=None):
        """Add an operation with object inputs, its contract and an accepted case."""
        if then is None:
            then = {"properties": {
                "input": {"type": "object", "minProperties": 1, "additionalProperties": False,
                          "properties": {name: {"type": ["boolean", "number"]}
                                         for name in ("flag", "on", "n")}},
                "value": {"required": ["keys"], "additionalProperties": False,
                          "properties": {"keys": {"type": "string"}}},
            }}
        rule = {"if": {"required": ["operation"],
                       "properties": {"operation": {"const": "parse_bundle"}}}}
        if then:
            rule["then"] = then
        self.edit_schema(lambda s: s["$defs"]["case"]["allOf"].append(rule))

        def add(m):
            m["operations"]["parse_bundle"] = "Input: a bundle. value: its keys."
            m["cases"].append({
                "id": "V-TST-010",
                "operation": "parse_bundle",
                "input": {"flag": False, "n": 1} if input is None else input,
                "expected": "accept",
                "value": {"keys": "a"} if value is None else value,
                "basis": "mandatory",
                "clauses": [clause("2.1", TD_CHAR)],
                "rule": "bundle",
            })
        self.edit(add)

    def add_rejected_case(self, operation, input):
        """Add a rejected case, V-TST-020, for an operation with object inputs."""
        def add(m):
            m["operations"][operation] = "Input: an object."
            m["cases"].append({
                "id": "V-TST-020",
                "operation": operation,
                "input": input,
                "expected": "reject",
                "error_category": ["scheme"],
                "basis": "mandatory",
                "clauses": [clause("2", SCHEME)],
                "rule": "invalid SVID",
            })
        self.edit(add)

    def add_svid_case(self, **input):
        """Add a rejected validate_svid case with the given input fields."""
        self.add_rejected_case("validate_svid", {
            "chain": [b64(b"leaf")], "private_key": b64(b"key"),
            "trust_domain": "example.org", "authorities": [b64(b"authority")], **input})

    def add_jwt_svid_case(self, jwk=None, **input):
        """Add a rejected validate_jwt_svid case with the given input fields and
        JWK parameters."""
        key = {"kty": "EC", "use": "jwt-svid", "kid": "key-1", "crv": "P-256",
               "x": "A" * 43, "y": "A" * 43, **(jwk or {})}
        self.add_rejected_case("validate_jwt_svid", {
            "token": "a.b.c", "audience": "reports", "trust_domain": "example.org",
            "jwt_authorities": {"keys": [key]}, **input})

    def add_jwt_bundles_case(self, jwk=None):
        """Add a rejected validate_jwt_with_bundles case with the given JWK
        parameters. The second trust domain's bundle has no keys."""
        key = {"kty": "EC", "use": "jwt-svid", "kid": "key-1", "crv": "P-256",
               "x": "A" * 43, "y": "A" * 43, **(jwk or {})}
        self.add_rejected_case("validate_jwt_with_bundles", {
            "token": "a.b.c", "audience": "reports",
            "bundles": {"example.org": {"keys": [key]}, "example.com": {"keys": []}}})

    def add_x509_bundles_case(self):
        """Add a rejected validate_x509_with_bundles case."""
        self.add_rejected_case("validate_x509_with_bundles", {
            "chain": [b64(b"leaf")], "private_key": b64(b"key"),
            "bundles": {"example.org": [b64(b"authority")], "example.com": [b64(b"other")]}})

    def run_check(self, *args, spiffe_repo=None):
        argv = ["--root", self.root, "--spiffe-repo", spiffe_repo or SPEC_REPO, *args]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                code = check.main(argv)
            except SystemExit as e:
                code = e.code
        return code, out.getvalue()

    def assertPasses(self, *args, **kw):
        code, out = self.run_check(*args, **kw)
        self.assertEqual(code, 0, out)
        return out

    def assertFails(self, *expected, args=(), code=1, **kw):
        got, out = self.run_check(*args, **kw)
        self.assertEqual(got, code, out)
        self.assertNotIn("Traceback", out)
        for text in expected:
            self.assertIn(text, out)
        return out


class DiscoveryTest(CheckTestCase):

    def test_valid_corpus_passes(self):
        out = self.assertPasses()
        self.assertIn("vectors/sample.json: ok", out)

    def test_corpus_without_manifests_fails(self):
        os.remove(self.path("vectors", "sample.json"))
        self.resum()
        self.assertFails("no manifests")

    def test_manifest_arguments_are_rejected(self):
        self.assertFails(args=[self.path("vectors", "sample.json")], code=2)

    def test_missing_spiffe_repo_argument_is_a_usage_error(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            with self.assertRaises(SystemExit) as cm:
                check.main(["--root", self.root])
        self.assertEqual(cm.exception.code, 2)

    def test_problems_in_every_manifest_are_reported(self):
        other = sample_manifest("other", "V-OTH")
        other["group"] = "wrong"
        self.write_manifest("other", other)
        self.edit(lambda m: m.__setitem__("group", "also-wrong"))
        self.assertFails("vectors/other.json: group", "vectors/sample.json: group")


class ChecksumTest(CheckTestCase):

    def sums(self):
        return self.read_text("vectors/SHA256SUMS")

    def test_missing_checksum_file_fails(self):
        os.remove(self.path("vectors", "SHA256SUMS"))
        self.assertFails("vectors/SHA256SUMS: missing")

    def test_deleted_manifest_with_checksum_entry_fails(self):
        self.write_manifest("other", sample_manifest("other", "V-OTH"))
        os.remove(self.path("vectors", "other.json"))
        self.assertFails("other.json", "no such manifest")

    def test_checksum_entry_without_manifest_fails(self):
        self.write_text("vectors/SHA256SUMS", self.sums() + "0" * 64 + "  ghost.json\n", resum=False)
        self.assertFails("ghost.json", "no such manifest")

    def test_manifest_without_checksum_entry_fails(self):
        self.write_manifest("other", sample_manifest("other", "V-OTH"), resum=False)
        self.assertFails("no entry for other.json")

    def test_digest_mismatch_fails(self):
        self.write_text("vectors/sample.json", self.read_text("vectors/sample.json") + "\n", resum=False)
        self.assertFails("sample.json", "does not match")

    def test_duplicate_line_fails(self):
        self.write_text("vectors/SHA256SUMS", self.sums() * 2, resum=False)
        self.assertFails("vectors/SHA256SUMS:2: duplicate")

    def test_duplicate_name_with_other_digest_fails(self):
        self.write_text("vectors/SHA256SUMS", self.sums() + "0" * 64 + "  sample.json\n", resum=False)
        self.assertFails("vectors/SHA256SUMS:2: duplicate entry for sample.json")

    def test_malformed_lines_fail(self):
        good = self.sums().rstrip("\n")
        digest, name = good.split("  ")
        forms = {
            "three fields": "abc def ghi",
            "binary-mode marker": f"{digest} *{name}",
            "one space": f"{digest} {name}",
            "tab separator": f"{digest}\t{name}",
            "uppercase hex": f"{digest.upper()}  {name}",
            "short digest": f"{digest[:-1]}  {name}",
            "trailing space": f"{good} ",
            "carriage return": f"{good}\r",
            "blank line": "",
        }
        for label, line in forms.items():
            with self.subTest(label):
                self.write_text("vectors/SHA256SUMS", f"{good}\n{line}\n", resum=False)
                self.assertFails("vectors/SHA256SUMS:2: malformed line")


class JsonTest(CheckTestCase):

    def test_invalid_json_fails(self):
        self.write_text("vectors/sample.json", self.read_text("vectors/sample.json") + "}")
        self.assertFails("vectors/sample.json: invalid JSON")

    def test_manifest_that_is_not_an_object_fails(self):
        for text in ("null", "[]", "1"):
            with self.subTest(text):
                self.write_text("vectors/sample.json", text + "\n")
                self.assertFails("vectors/sample.json: must be a JSON object")

    def test_duplicate_key_in_case_fails(self):
        text = self.read_text("vectors/sample.json").replace(
            '"rule": "wrong scheme"', '"rule": "wrong scheme",\n      "expected": "reject"')
        self.write_text("vectors/sample.json", text)
        self.assertFails('V-TST-003: duplicate key "expected"')

    def test_duplicate_top_level_key_fails(self):
        text = self.read_text("vectors/sample.json").replace(
            '"group": "sample"', '"group": "sample",\n  "group": "sample"')
        self.write_text("vectors/sample.json", text)
        self.assertFails('vectors/sample.json: duplicate key "group"')

    def test_non_ascii_bytes_fail(self):
        text = self.read_text("vectors/sample.json").replace("\\u00e9", "é")
        self.write_text("vectors/sample.json", text)
        self.assertFails("vectors/sample.json: not ASCII")

    def test_unpaired_surrogate_fails(self):
        forms = {
            "high surrogate": ("V-TST-003", "input", "http://example.org/\ud800", None),
            "low surrogate": ("V-TST-003", "input", "http://example.org/\udc00", None),
            "with input_bytes": ("V-TST-003", "input", "http://example.org/\ud800", 21),
            "reversed pair": ("V-TST-003", "input", "http://example.org/\ude00\ud83d", None),
            "in a rule": ("V-TST-001", "rule", "valid \ud800 ID", None),
        }
        for label, (cid, field, value, size) in forms.items():
            with self.subTest(label):
                self.setUp()

                def change(c):
                    c[field] = value
                    if size is not None:
                        c["input_bytes"] = size
                self.edit_case(cid, change)
                out = self.assertFails(f"{cid}: {field}: unpaired surrogate")
                self.assertEqual(out.count("unpaired surrogate"), 1, out)

    def test_unpaired_surrogate_in_a_key_fails(self):
        self.edit(lambda m: m["operations"].__setitem__("parse_\ud800", "x"))
        self.assertFails("vectors/sample.json: operations: unpaired surrogate in a key")

    def test_surrogate_pair_passes(self):
        # U+1F600, written as the escaped pair \ud83d\ude00: 4 bytes in UTF-8.
        self.edit_case("V-TST-005", lambda c: c.update(
            input="spiffe://example.org/\U0001F600", input_bytes=25))
        self.assertIn("\\ud83d\\ude00", self.read_text("vectors/sample.json"))
        self.assertPasses()

    def test_escaped_non_ascii_passes(self):
        self.assertIn("\\u00e9", self.read_text("vectors/sample.json"))
        self.assertPasses()

    def test_non_standard_number_fails(self):
        text = self.read_text("vectors/sample.json").replace(
            '"input_bytes": 20', '"input_bytes": NaN')
        self.write_text("vectors/sample.json", text)
        self.assertFails("vectors/sample.json: invalid JSON")


class SchemaTest(CheckTestCase):

    def test_invalid_schema_fails(self):
        self.edit_schema(lambda s: s["properties"].__setitem__("group", {"type": 5}))
        self.assertFails("schema/vectors.schema.json: invalid schema")

    def test_schema_that_is_not_an_object_fails(self):
        for text in ("null", "true", "[]"):
            with self.subTest(text):
                with open(self.path("schema", "vectors.schema.json"), "w") as f:
                    f.write(text + "\n")
                self.assertFails("schema/vectors.schema.json: must be a JSON object")

    def test_identifiers_must_match_exactly(self):
        fields = {
            "id": (": id: ", lambda m, f: m["cases"][0].__setitem__("id", f(m["cases"][0]["id"]))),
            "group": ("group", lambda m, f: m.__setitem__("group", f(m["group"]))),
            "commit": ("spec/commit", lambda m, f: m["spec"].__setitem__("commit", f(m["spec"]["commit"]))),
            "document": ("spec/document", lambda m, f: m["spec"].__setitem__("document", f(m["spec"]["document"]))),
            "document_blob": ("spec/document_blob", lambda m, f: m["spec"].__setitem__(
                "document_blob", f(m["spec"]["document_blob"]))),
            "section": ("V-TST-001: clauses/0/section", lambda m, f: m["cases"][0]["clauses"][0].__setitem__(
                "section", f(m["cases"][0]["clauses"][0]["section"]))),
        }
        changes = {
            "trailing LF": lambda v: v + "\n",
            "trailing CRLF": lambda v: v + "\r\n",
            "trailing space": lambda v: v + " ",
            "embedded LF": lambda v: v[:2] + "\n" + v[2:],
        }
        for field, (where, setter) in fields.items():
            for label, change in changes.items():
                with self.subTest(f"{field}, {label}"):
                    self.setUp()
                    self.edit(lambda m: setter(m, change))
                    problem = ("does not match" if label == "trailing space"
                               else "must not contain a character matching [\\r\\n]")
                    out = self.assertFails(where, problem)
                    # Diagnostics stay one line per problem.
                    self.assertTrue(all(line.startswith(("vectors/", "FAIL")) for line in out.splitlines()), out)

    def test_other_valid_identifiers_pass(self):
        def change(m):
            m["cases"][0]["id"] = "V-TSTLONG-999"
            m["cases"][0]["clauses"][0]["section"] = "2.1"
        self.edit(change)
        self.assertPasses()

    def test_unresolvable_ref_is_one_problem(self):
        self.write_manifest("other", sample_manifest("other", "V-OTH"))
        self.edit_schema(lambda s: s["properties"]["cases"]["items"].__setitem__("$ref", "#/$defs/cases"))
        out = self.assertFails("schema/vectors.schema.json", "#/$defs/cases")
        self.assertEqual(out.count("$defs/cases"), 1, out)

    def test_schema_with_duplicate_key_fails(self):
        p = self.path("schema", "vectors.schema.json")
        with open(p) as f:
            text = f.read()
        with open(p, "w") as f:
            f.write(text.replace('"type": "object",', '"type": "object", "type": "object",', 1))
        self.assertFails('schema/vectors.schema.json: duplicate key "type"')

    def test_schema_violation_names_the_case(self):
        self.edit_case("V-TST-003", lambda c: c.pop("rule"))
        self.assertFails("V-TST-003", "'rule' is a required property")

    def test_repeated_error_category_fails(self):
        self.edit_case("V-TST-003", lambda c: c.__setitem__("error_category", ["scheme", "scheme"]))
        self.assertFails("V-TST-003", "non-unique")


class OperationContractTest(CheckTestCase):

    def test_parse_id_value_without_keys_fails(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("value", {}))
        self.assertFails("V-TST-001", "'trust_domain' is a required property")

    def test_parse_id_value_without_path_fails(self):
        self.edit_case("V-TST-001", lambda c: c["value"].pop("path"))
        self.assertFails("V-TST-001", "'path' is a required property")

    def test_parse_id_value_with_unknown_key_fails(self):
        self.edit_case("V-TST-001", lambda c: c["value"].__setitem__("port", "1"))
        self.assertFails("V-TST-001", "'port' was unexpected")

    def test_parse_id_object_input_fails(self):
        self.edit_case("V-TST-003", lambda c: c.__setitem__("input", {"x": "y"}))
        self.assertFails("V-TST-003", "is not of type 'string'")

    def test_parse_trust_domain_value_with_path_fails(self):
        self.edit_case("V-TST-006", lambda c: c["value"].__setitem__("path", "/x"))
        self.assertFails("V-TST-006", "'path' was unexpected")

    def test_parse_trust_domain_object_input_fails(self):
        self.edit_case("V-TST-007", lambda c: c.__setitem__("input", {"x": "y"}))
        self.assertFails("V-TST-007", "is not of type 'string'")

    def test_operation_without_contract_fails(self):
        def add(m):
            m["operations"]["parse_bundle"] = "Input: a bundle."
            m["cases"][2]["operation"] = "parse_bundle"
        self.edit(add)
        self.assertFails("V-TST-003", "parse_bundle", "no contract")

    def test_operation_with_contract_passes(self):
        self.add_bundle_operation()
        self.assertPasses()

    def test_contract_value_rules_apply(self):
        self.add_bundle_operation(value={})
        self.assertFails("V-TST-010", "'keys' is a required property")

    def test_contract_without_input_and_value_rules_fails(self):
        forms = {
            "condition only": {},
            "input only": {"properties": {"input": {"type": "object"}}},
            "value only": {"properties": {"value": {"required": ["keys"]}}},
            "empty input rule": {"properties": {"input": {}, "value": {"required": ["keys"]}}},
            "true value rule": {"properties": {"input": {"type": "object"}, "value": True}},
            "both empty": {"properties": {"input": {}, "value": {}}},
        }
        for label, then in forms.items():
            with self.subTest(label):
                self.setUp()
                self.add_bundle_operation(then=then)
                self.assertFails("V-TST-010", "parse_bundle", "no contract")

    def test_contract_that_checks_no_shape_fails(self):
        value = {"required": ["keys"], "additionalProperties": False}
        exact = {"type": "object", "required": ["n"], "additionalProperties": False}
        forms = {
            "descriptions only": ({"description": "A bundle."}, {"description": "Its keys."}),
            "any input": ({"description": "A bundle."}, value),
            "any object": ({"type": "object"}, value),
            "no required member": ({"type": "object", "additionalProperties": False,
                                    "properties": {"n": {"type": "integer"}}}, value),
            "unknown members": ({**exact, "additionalProperties": True,
                                 "properties": {"n": {"type": "integer"}}}, value),
            "member with a description only": (
                {**exact, "properties": {"n": {"description": "A number."}}}, value),
            "any value": ({**exact, "properties": {"n": {"type": "integer"}}},
                          {"description": "Its keys."}),
        }
        for label, (input_rule, value_rule) in forms.items():
            with self.subTest(label):
                self.setUp()
                if value_rule is value:
                    value_rule = {**value, "properties": {"keys": {"type": "string"}}}
                self.add_bundle_operation(input={"n": 1}, then={
                    "properties": {"input": input_rule, "value": value_rule}})
                field = "value" if label == "any value" else "input"
                self.assertFails("V-TST-010", "parse_bundle", f"no contract for {field}")

    def test_value_rule_is_needed_without_an_accepted_case(self):
        for rule, passes in (({"description": "Its keys."}, False), (False, True)):
            with self.subTest(rule):
                self.setUp()
                self.add_bundle_operation(then={"properties": {
                    "input": {"type": "object", "required": ["n"], "additionalProperties": False,
                              "properties": {"n": {"type": "integer"}}},
                    "value": rule}}, input={"n": 1})

                def reject(c):
                    del c["value"]
                    c.update(expected="reject", error_category=["scheme"])
                self.edit_case("V-TST-010", reject)
                if passes:
                    self.assertPasses()
                else:
                    self.assertFails("V-TST-010", "no contract for value")

    def test_missing_contract_is_one_problem_per_operation(self):
        self.add_bundle_operation(then={})
        self.add_twin("V-TST-010", input={"n": 2})
        self.assertEqual(self.assertFails("parse_bundle").count("no contract"), 1)

    def test_validate_svid_passes(self):
        self.add_svid_case()
        self.assertPasses()

    def test_validate_svid_input_rules_apply(self):
        self.add_svid_case()
        forms = {
            "string": (lambda c: c.__setitem__("input", "MIIB"), "is not of type 'object'"),
            "no key": (lambda c: c["input"].pop("private_key"), "'private_key' is a required"),
            "unknown key": (lambda c: c["input"].__setitem__("x", "y"), "'x' was unexpected"),
            "empty chain": (lambda c: c["input"].__setitem__("chain", []), "input/chain"),
            "empty authorities": (lambda c: c["input"].__setitem__("authorities", []),
                                  "input/authorities"),
        }
        valid = self.manifest()
        for label, (change, message) in forms.items():
            with self.subTest(label):
                self.write_manifest("sample", valid)
                self.edit_case("V-TST-020", change)
                self.assertFails("V-TST-020", message)

    def test_validate_svid_bytes_must_be_base64(self):
        for text in ("", "TUl", "TUlJQg", "TUlJ-_==", "TU lJ", "TUlJ\n", "TUlJ=", "=TUl"):
            with self.subTest(text):
                self.setUp()
                self.add_svid_case(private_key=text)
                self.assertFails("V-TST-020: input/private_key")

    def test_validate_jwt_svid_passes(self):
        # A token can hold anything a validator can receive.
        for token in ("a.b.c", "", "a.b.c\n", '{"payload":"b"}', "a.b.\u00e9"):
            with self.subTest(token):
                self.setUp()
                self.add_jwt_svid_case(token=token)
                self.assertPasses()

    def test_validate_jwt_svid_input_rules_apply(self):
        self.add_jwt_svid_case()
        forms = {
            "string": (lambda c: c.__setitem__("input", "a.b.c"), "is not of type 'object'"),
            "no audience": (lambda c: c["input"].pop("audience"), "'audience' is a required"),
            "audience list": (lambda c: c["input"].__setitem__("audience", ["reports"]),
                              "input/audience"),
            "unknown key": (lambda c: c["input"].__setitem__("x", "y"), "'x' was unexpected"),
            "no authorities": (lambda c: c["input"]["jwt_authorities"].__setitem__("keys", []),
                               "input/jwt_authorities/keys"),
        }
        valid = self.manifest()
        for label, (change, message) in forms.items():
            with self.subTest(label):
                self.write_manifest("sample", valid)
                self.edit_case("V-TST-020", change)
                self.assertFails("V-TST-020", message)

    def test_validate_jwt_svid_authority_rules_apply(self):
        forms = {
            "other use": {"use": "x509-svid"},
            "other curve": {"crv": "P-384"},
            "empty kid": {"kid": ""},
            "private key": {"d": "A" * 43},
            "short x": {"x": "A" * 42},
            "padded x": {"x": "A" * 43 + "="},
            "base64 y": {"y": "+" + "A" * 42},
            "trailing bits in y": {"y": "A" * 42 + "B"},
            "line feed after y": {"y": "A" * 43 + "\n"},
        }
        for label, jwk in forms.items():
            with self.subTest(label):
                self.setUp()
                self.add_jwt_svid_case(jwk)
                self.assertFails("V-TST-020: input/jwt_authorities/keys/0")

    def test_validate_with_bundles_passes(self):
        for add_case in (self.add_jwt_bundles_case, self.add_x509_bundles_case):
            with self.subTest(add_case.__name__):
                self.setUp()
                add_case()
                self.assertPasses()

    def assert_input_rules_apply(self, forms):
        """Check that each (change to the input, message) fails for V-TST-020."""
        valid = self.manifest()
        for label, (change, message) in forms.items():
            with self.subTest(label):
                self.write_manifest("sample", valid)
                self.edit_case("V-TST-020", lambda c: change(c["input"]))
                self.assertFails("V-TST-020", message)

    def test_validate_jwt_with_bundles_input_rules_apply(self):
        self.add_jwt_bundles_case()
        self.assert_input_rules_apply({
            "no audience": (lambda i: i.pop("audience"), "'audience' is a required"),
            "no bundles": (lambda i: i.pop("bundles"), "'bundles' is a required"),
            "unknown key": (lambda i: i.__setitem__("trust_domain", "example.org"),
                            "'trust_domain' was unexpected"),
            "empty bundles": (lambda i: i.__setitem__("bundles", {}), "input/bundles"),
            "unnamed trust domain": (lambda i: i["bundles"].__setitem__("", {"keys": []}),
                                     "input/bundles"),
            "bundle without keys member": (lambda i: i["bundles"].__setitem__("example.com", {}),
                                           "input/bundles/example.com"),
            "bundle as a list": (lambda i: i["bundles"].__setitem__("example.com", []),
                                 "input/bundles/example.com"),
        })

    def test_validate_jwt_with_bundles_authority_rules_apply(self):
        self.add_jwt_bundles_case({"d": "A" * 43})
        self.assertFails("V-TST-020: input/bundles/example.org/keys/0")

    def test_validate_x509_with_bundles_input_rules_apply(self):
        self.add_x509_bundles_case()
        self.assert_input_rules_apply({
            "no key": (lambda i: i.pop("private_key"), "'private_key' is a required"),
            "no bundles": (lambda i: i.pop("bundles"), "'bundles' is a required"),
            "unknown key": (lambda i: i.__setitem__("trust_domain", "example.org"),
                            "'trust_domain' was unexpected"),
            "empty chain": (lambda i: i.__setitem__("chain", []), "input/chain"),
            "empty bundles": (lambda i: i.__setitem__("bundles", {}), "input/bundles"),
            "unnamed trust domain": (lambda i: i["bundles"].__setitem__("", [b64(b"x")]),
                                     "input/bundles"),
            "bundle without authorities": (lambda i: i["bundles"].__setitem__("example.com", []),
                                           "input/bundles/example.com"),
            "authority not base64": (lambda i: i["bundles"].__setitem__("example.com", ["TUl"]),
                                     "input/bundles/example.com/0"),
        })

    def test_svid_accept_fails(self):
        def accept(c):
            del c["error_category"]
            c.update(expected="accept", value={"spiffe_id": "spiffe://example.org/workload"})
        for add_case in (self.add_svid_case, self.add_jwt_svid_case,
                         self.add_jwt_bundles_case, self.add_x509_bundles_case):
            with self.subTest(add_case.__name__):
                self.setUp()
                add_case()
                self.edit_case("V-TST-020", accept)
                self.assertFails("V-TST-020", "False schema does not allow")
                self.edit_case("V-TST-020", lambda c: c.pop("value"))
                self.assertFails("V-TST-020", "'value' is a required property")

    def test_parse_trust_domain_value_without_trust_domain_fails(self):
        self.edit_case("V-TST-006", lambda c: c.__setitem__("value", {}))
        self.assertFails("V-TST-006", "'trust_domain' is a required property")


class ValueConsistencyTest(CheckTestCase):

    def test_parse_id_path_inconsistent_with_input_fails(self):
        self.edit_case("V-TST-001", lambda c: c["value"].__setitem__("path", "/other"))
        self.assertFails("V-TST-001", "value does not match input")

    def test_parse_id_trust_domain_inconsistent_with_input_fails(self):
        self.edit_case("V-TST-001", lambda c: c["value"].__setitem__("trust_domain", "example.com"))
        self.assertFails("V-TST-001", "value does not match input")

    def test_parse_id_path_moved_into_trust_domain_fails(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__(
            "value", {"trust_domain": "example.org/a", "path": ""}))
        self.assertFails("V-TST-001", "value does not match input")

    def test_parse_id_trust_domain_moved_into_path_fails(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__(
            "value", {"trust_domain": "example", "path": ".org/a"}))
        self.assertFails("V-TST-001", "value does not match input")

    def test_parse_id_upper_case_scheme_passes(self):
        self.assertEqual(self.manifest()["cases"][1]["input"], "SPIFFE://example.org")
        self.assertPasses()

    def test_parse_id_non_ascii_scheme_lookalike_fails(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("input", "ſpiffe://example.org/a"))
        self.assertFails("V-TST-001", "value does not match input")

    def test_parse_id_input_without_scheme_fails(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("input", "example.org/a"))
        self.assertFails("V-TST-001", "value does not match input")

    def test_parse_trust_domain_value_differs_from_input_fails(self):
        self.edit_case("V-TST-006", lambda c: c["value"].__setitem__("trust_domain", "example.com"))
        self.assertFails("V-TST-006", "value does not match input")

    def test_query_or_fragment_in_an_accepted_value_fails(self):
        for text in ("?q", "#f"):
            values = {
                "V-TST-001": [("spiffe://example.org/a" + text, {"path": "/a" + text}),
                              (f"spiffe://example.org{text}/a", {"trust_domain": "example.org" + text})],
                "V-TST-006": [("example.org" + text, {"trust_domain": "example.org" + text})],
            }
            for cid, forms in values.items():
                for inp, value in forms:
                    with self.subTest(inp):
                        self.setUp()

                        def change(c):
                            c["input"] = inp
                            c["value"].update(value)
                        self.edit_case(cid, change)
                        self.assertFails(cid, "? or #")

    def test_query_in_a_rejected_input_passes(self):
        self.edit_case("V-TST-003", lambda c: c.__setitem__("input", "spiffe://example.org/a?q"))
        self.assertPasses()


class ContradictionTest(CheckTestCase):
    """Live cases of a group with the same operation and input."""

    def test_opposite_outcomes_fail(self):
        self.add_twin("V-TST-001", expected="reject", value=None, error_category=["scheme"])
        self.assertFails("V-TST-009: contradicts V-TST-001")

    def test_different_values_fail(self):
        self.add_bundle_operation()
        self.add_twin("V-TST-010", value={"keys": "b"})
        self.assertFails("V-TST-009: contradicts V-TST-010")

    def test_key_order_does_not_hide_a_contradiction(self):
        self.add_bundle_operation()
        self.add_twin("V-TST-010", input={"n": 1, "flag": False}, value={"keys": "b"})
        self.assertFails("V-TST-009: contradicts V-TST-010")

    def test_unscored_case_does_not_hide_a_contradiction(self):
        self.add_twin("V-TST-001", expected="reject", value=None, error_category=["scheme"])

        def insert(m):
            first = {**m["cases"][0], "id": "V-TST-000", "expected": None, "ambiguity": "unclear"}
            del first["value"]
            m["cases"].insert(0, first)
        self.edit(insert)
        self.assertFails("V-TST-009: contradicts V-TST-001")

    def test_different_json_inputs_pass(self):
        for changed in ({"flag": 0, "n": 1}, {"flag": False, "n": 1.0}):
            with self.subTest(changed):
                self.setUp()
                self.add_bundle_operation()
                self.add_twin("V-TST-010", input=changed, value={"keys": "b"})
                self.assertNotIn("V-TST-009", self.assertPasses())

    def test_array_order_makes_a_different_input(self):
        self.add_svid_case(chain=[b64(b"one"), b64(b"two")])
        self.add_twin("V-TST-020", input={
            **self.manifest()["cases"][-1]["input"], "chain": [b64(b"two"), b64(b"one")]})
        self.assertNotIn("V-TST-009", self.assertPasses())

    def test_retired_twin_passes(self):
        self.add_twin("V-TST-001", expected="reject", value=None, error_category=["scheme"],
                      retired="wrong outcome")
        self.assertNotIn("V-TST-009", self.assertPasses())

    def test_same_input_in_another_operation_passes(self):
        # V-TST-006 accepts the same string as a trust domain.
        self.add_twin("V-TST-003", input="example.org")
        self.assertNotIn("V-TST-009", self.assertPasses())

    def test_same_input_in_another_group_passes(self):
        other = sample_manifest("other", "V-OTH")
        other["cases"][0].update(expected="reject", error_category=["scheme"])
        del other["cases"][0]["value"]
        self.write_manifest("other", other)
        self.assertNotIn("V-TST-001", self.assertPasses())

    def test_same_expectation_passes_with_a_warning(self):
        self.add_twin("V-TST-001")
        self.assertIn("warning: vectors/sample.json: V-TST-009: same operation and input "
                      "as V-TST-001", self.assertPasses())

    def test_unscored_twin_passes_with_a_warning(self):
        self.add_twin("V-TST-001", expected=None, value=None, ambiguity="unclear")
        self.assertIn("warning: vectors/sample.json: V-TST-009", self.assertPasses())


class ClauseTest(CheckTestCase):

    def test_subsection_clause_cited_as_parent_section_fails(self):
        self.edit_case("V-TST-001", lambda c: c["clauses"][0].__setitem__("section", "2"))
        self.assertFails("V-TST-001", "not found in section 2")

    def test_subsection_category_clause_cited_as_parent_section_fails(self):
        self.edit(lambda m: m["error_categories"]["trust_domain_char"].__setitem__("section", "2"))
        self.assertFails("trust_domain_char", "not found in section 2")

    def test_whitespace_only_case_clause_fails(self):
        self.edit_case("V-TST-001", lambda c: c["clauses"][0].__setitem__("text", " " * 12))
        self.assertFails("V-TST-001: clauses/0/text")

    def test_whitespace_only_category_clause_fails(self):
        self.edit(lambda m: m["error_categories"]["scheme"].__setitem__("text", "\n" + " " * 12))
        self.assertFails("vectors/sample.json: error_categories/scheme/text")

    def test_missing_section_fails(self):
        self.edit_case("V-TST-001", lambda c: c["clauses"][0].__setitem__("section", "9"))
        self.assertFails("V-TST-001", "no section 9")

    def test_clause_not_in_document_fails(self):
        self.edit_case("V-TST-001", lambda c: c["clauses"][0].__setitem__("text", "The trust domain MAY be anything."))
        self.assertFails("V-TST-001", "not found in section 2.1")

    def test_code_blocks_are_not_parsed_as_headings(self):
        # Section 2 has inline code written with triple backticks, and TRAILING
        # follows a code block with a line that starts with "#".
        self.assertEqual(self.manifest()["cases"][3]["clauses"][0]["text"], TRAILING)
        self.assertPasses()

    def test_clause_across_a_line_break_passes(self):
        # SCHEME spans two lines in the document; whitespace is normalized.
        self.assertPasses()


class SectionsTest(unittest.TestCase):
    """How the pinned document is split into sections."""

    def assertOwnText(self, document, section, text, parent="2"):
        secs = check.sections(textwrap.dedent(document))
        self.assertIn(text, secs[section])
        self.assertNotIn(text, secs[parent])

    def test_code_block_ends_only_at_a_matching_fence(self):
        blocks = {
            "shorter fence inside a longer one": ["````", "```", "### 9. Example", "```", "````"],
            "backtick fence inside a tilde fence": ["~~~", "```", "### 9. Example", "```", "~~~"],
            "fence with trailing text": ["```", "``` text", "### 9. Example", "```"],
        }
        for label, block in blocks.items():
            with self.subTest(label):
                document = "\n".join(["## 2. Identity", "", *block, "", "After the block.",
                                       "", "### 2.1. Sub", "", "Child text.", ""])
                secs = check.sections(document)
                self.assertNotIn("9", secs)
                self.assertIn("### 9. Example", secs["2"])
                self.assertIn("After the block.", secs["2"])
                self.assertIn("Child text.", secs["2.1"])
                self.assertNotIn("Child text.", secs["2"])

    def test_numbered_heading_without_title(self):
        for heading in ("### 2.1", "### 2.1."):
            with self.subTest(heading):
                self.assertOwnText(f"## 2. Identity\n\nParent.\n\n{heading}\n\nChild text.\n",
                                   "2.1", "Child text.")

    def test_indented_heading(self):
        for indent in (1, 2, 3):
            with self.subTest(indent):
                self.assertOwnText(f"## 2. Identity\n\nParent.\n\n{' ' * indent}### 2.1. Path"
                                   "\n\nChild text.\n", "2.1", "Child text.")

    def test_four_space_indent_is_not_a_heading(self):
        secs = check.sections("## 2. Identity\n\n    ### 2.1. Path\n\nText.\n")
        self.assertNotIn("2.1", secs)


class IdentifierTest(CheckTestCase):

    def test_duplicate_id_in_manifest_fails(self):
        self.edit_case("V-TST-002", lambda c: c.__setitem__("id", "V-TST-001"))
        self.assertFails("V-TST-001: duplicate ID")

    def test_duplicate_id_across_manifests_fails(self):
        other = sample_manifest("other", "V-OTH")
        other["cases"][0]["id"] = "V-TST-001"
        self.write_manifest("other", other)
        self.assertFails("V-TST-001: duplicate ID")

    def test_unknown_operation_fails(self):
        self.edit_case("V-TST-003", lambda c: c.__setitem__("operation", "parse_other"))
        self.assertFails("V-TST-003", "operation parse_other is not defined")

    def test_unknown_category_fails(self):
        self.edit_case("V-TST-003", lambda c: c.__setitem__("error_category", ["nope"]))
        self.assertFails("V-TST-003", "error category nope is not defined")

    def test_unused_operation_fails(self):
        self.edit(lambda m: m["operations"].__setitem__("parse_unused", "x"))
        self.assertFails("operation parse_unused is defined but no case uses it")

    def test_unused_category_fails(self):
        self.edit(lambda m: m["error_categories"].__setitem__("unused", clause("2.2", TRAILING)))
        self.assertFails("error category unused is defined but no case uses it")

    def test_group_differs_from_file_name_fails(self):
        self.edit(lambda m: m.__setitem__("group", "other"))
        self.assertFails("vectors/sample.json: group")


class SpecPinTest(CheckTestCase):

    def test_unknown_commit_fails(self):
        self.edit(lambda m: m["spec"].__setitem__("commit", "f" * 40))
        self.assertFails("vectors/sample.json", "f" * 40, "not found")

    def test_missing_document_fails(self):
        self.edit(lambda m: m["spec"].__setitem__("document", "standards/OTHER.md"))
        self.assertFails("vectors/sample.json", "standards/OTHER.md", "not found")

    def test_document_blob_mismatch_fails(self):
        self.edit(lambda m: m["spec"].__setitem__("document_blob", BLOB_2))
        self.assertFails("vectors/sample.json", "document_blob")

    def test_later_pin_passes(self):
        self.edit(lambda m: m["spec"].update(commit=COMMIT_2, document_blob=BLOB_2))
        self.assertPasses()

    def test_spiffe_repo_that_is_not_a_git_repository_is_a_usage_error(self):
        self.assertFails("--spiffe-repo", code=2, spiffe_repo=self.path("vectors"))


class InputBytesTest(CheckTestCase):

    def test_input_bytes_mismatch_fails(self):
        self.edit_case("V-TST-002", lambda c: c.__setitem__("input_bytes", 21))
        self.assertFails("V-TST-002", "input_bytes is 21")

    def test_input_bytes_counts_utf8_bytes(self):
        self.edit_case("V-TST-005", lambda c: c.__setitem__("input_bytes", 25))
        self.assertFails("V-TST-005", "input_bytes is 25")


class SinceTest(CheckTestCase):
    """--since compares the working tree with a tag of the corpus repository."""

    def setUp(self):
        super().setUp()
        git(self.root, "init", "--quiet")
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "-m", "corpus")
        git(self.root, "tag", "v1.0.0")

    def since(self):
        return self.assertPasses("--since", "v1.0.0")

    def since_fails(self, *expected):
        return self.assertFails(*expected, args=["--since", "v1.0.0"])

    # Failing changes

    def test_removed_manifest_fails(self):
        self.write_manifest("other", sample_manifest("other", "V-OTH"))
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "-m", "other")
        git(self.root, "tag", "v1.1.0")
        os.remove(self.path("vectors", "other.json"))
        self.resum()
        self.assertFails("vectors/other.json", "in v1.1.0", args=["--since", "v1.1.0"])

    def test_deleted_case_fails(self):
        self.edit(lambda m: m["cases"].pop(3))
        self.since_fails("V-TST-004", "deleted")

    def test_changed_input_fails(self):
        def change(c):
            c["input"] = "spiffe://example.org/other"
            c["value"]["path"] = "/other"
        self.edit_case("V-TST-001", change)
        self.since_fails("V-TST-001: input changed")

    def test_changed_operation_fails(self):
        def change(c):
            c["operation"] = "parse_id"
            c["input"] = "spiffe://example.org"
            c["value"]["path"] = ""
        self.edit_case("V-TST-006", change)
        self.since_fails("V-TST-006: operation changed")

    def test_unretired_case_fails(self):
        self.edit_case("V-TST-008", lambda c: c.pop("retired"))
        self.since_fails("V-TST-008", "no longer retired")

    def test_object_input_type_change_fails(self):
        self.add_bundle_operation(input={"flag": False, "on": True})
        git(self.root, "commit", "--quiet", "-am", "bundle")
        git(self.root, "tag", "v1.1.0")
        for changed in ({"flag": 0, "on": True}, {"flag": False, "on": 1}):
            with self.subTest(changed):
                self.edit_case("V-TST-010", lambda c: c.__setitem__("input", changed))
                self.assertFails("V-TST-010: input changed", args=["--since", "v1.1.0"])

    def test_number_representation_change_is_a_changed_input(self):
        # Inputs are fixed test data, and a typed consumer can read 1 and 1.0
        # differently, so --since treats this as a different input.
        self.add_bundle_operation(input={"n": 1})
        git(self.root, "commit", "--quiet", "-am", "bundle")
        git(self.root, "tag", "v1.1.0")
        self.edit_case("V-TST-010", lambda c: c.__setitem__("input", {"n": 1.0}))
        self.assertFails("V-TST-010: input changed", args=["--since", "v1.1.0"])

    def test_published_manifest_that_is_not_an_object_fails(self):
        valid = self.read_text("vectors/sample.json")
        for n, text in enumerate(("null", "[]", "{")):
            with self.subTest(text):
                self.write_text("vectors/sample.json", text + "\n")
                git(self.root, "commit", "--quiet", "-am", "broken")
                git(self.root, "tag", f"v1.1.{n}")
                self.write_text("vectors/sample.json", valid)
                self.assertFails(f"vectors/sample.json at v1.1.{n}",
                                 args=["--since", f"v1.1.{n}"])

    def test_summary_lines_stay_one_line(self):
        self.add_case(id="V-TST-009\n")
        out = self.since_fails("V-TST-009\\n: added (scored)")
        self.assertNotIn("\n: added", out)

    def test_object_input_key_order_is_not_a_change(self):
        self.add_bundle_operation(input={"flag": False, "on": True})
        git(self.root, "commit", "--quiet", "-am", "bundle")
        git(self.root, "tag", "v1.1.0")
        self.edit_case("V-TST-010", lambda c: c.__setitem__("input", {"on": True, "flag": False}))
        self.assertNotIn("V-TST-010", self.assertPasses("--since", "v1.1.0"))

    def remove_object(self, rev):
        oid = git(self.root, "rev-parse", rev)
        os.remove(self.path(".git", "objects", oid[:2], oid[2:]))

    def test_unreadable_published_tree_fails(self):
        self.remove_object("v1.0.0^{tree}")
        self.since_fails("cannot list vectors/ at v1.0.0")

    def test_unreadable_published_manifest_fails(self):
        self.remove_object("v1.0.0:vectors/sample.json")
        self.since_fails("cannot read vectors/sample.json at v1.0.0")

    def test_malformed_manifest_fails_with_since(self):
        for text in ("{", "null"):
            with self.subTest(text):
                self.write_text("vectors/sample.json", text + "\n")
                self.since_fails("vectors/sample.json")

    def test_missing_tag_is_a_usage_error(self):
        self.assertFails("v9.9.9", args=["--since", "v9.9.9"], code=2)

    def test_corpus_outside_git_is_a_usage_error(self):
        shutil.rmtree(self.path(".git"))
        self.assertFails("--since", args=["--since", "v1.0.0"], code=2)

    # Reported changes

    def test_no_change_is_reported(self):
        self.assertIn("No changes since v1.0.0", self.since())

    def test_added_scored_case_is_reported(self):
        self.add_case()
        self.assertIn("V-TST-009: added (scored)", self.since())

    def test_added_unscored_case_is_reported(self):
        self.add_case(expected=None, ambiguity="unclear")
        self.edit_case("V-TST-009", lambda c: c.pop("value"))
        self.assertIn("V-TST-009: added (unscored)", self.since())

    def test_changed_expected_is_reported(self):
        def change(c):
            c["expected"] = None
            c.pop("error_category")
            c["ambiguity"] = "unclear"
        self.edit_case("V-TST-004", change)
        out = self.since()
        self.assertIn("V-TST-004: expected reject -> null", out)
        self.assertIn("now unscored", out)

    def test_changed_value_is_reported(self):
        def change(c):
            c["expected"] = "reject"
            c.pop("value")
            c["error_category"] = ["trust_domain_char"]
        self.edit_case("V-TST-006", change)
        out = self.since()
        self.assertIn("V-TST-006: expected accept -> reject", out)
        self.assertIn("value changed", out)

    def test_changed_basis_is_reported(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("basis", "recommended"))
        self.assertIn("V-TST-001: basis mandatory -> recommended", self.since())

    def test_newly_scored_case_is_reported(self):
        def change(c):
            c["expected"] = "reject"
            c.pop("ambiguity")
            c["error_category"] = ["path_trailing_slash"]
        self.edit_case("V-TST-005", change)
        self.assertIn("now scored", self.since())

    def test_newly_retired_case_is_reported(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("retired", "superseded"))
        self.assertIn("V-TST-001: retired", self.since())

    def test_spec_pin_change_is_reported(self):
        self.edit(lambda m: m["spec"].update(commit=COMMIT_2, document_blob=BLOB_2))
        out = self.since()
        self.assertIn(f"spec.commit {COMMIT_1} -> {COMMIT_2}", out)
        self.assertIn(f"spec.document_blob {BLOB_1} -> {BLOB_2}", out)

    def test_format_version_change_is_reported(self):
        self.edit_schema(lambda s: s["properties"].__setitem__("format_version", {"enum": [1, 2]}))
        self.edit(lambda m: m.__setitem__("format_version", 2))
        self.assertIn("format_version 1 -> 2", self.since())

    def test_new_manifest_is_reported(self):
        self.write_manifest("other", sample_manifest("other", "V-OTH"))
        out = self.since()
        self.assertIn("vectors/other.json: new manifest", out)
        self.assertIn("V-OTH-001: added (scored)", out)

    def test_wording_change_is_not_reported(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("rule", "reworded"))
        self.assertIn("No changes since v1.0.0", self.since())


class ReleaseTest(CheckTestCase):
    """--release compares the changes since a tag with the versioning table."""

    PATCH, MINOR, MAJOR = "v1.0.1", "v1.1.0", "v2.0.0"

    def setUp(self):
        super().setUp()
        git(self.root, "init", "--quiet", "-b", "main")
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "-m", "corpus")
        git(self.root, "tag", "v1.0.0")

    def release(self, version, since="v1.0.0"):
        return ["--since", since, "--release", version]

    def assertNeeds(self, level, *expected):
        """Check that the changes pass at this version and fail one level below it."""
        lower = {self.MINOR: self.PATCH, self.MAJOR: self.MINOR}.get(level)
        if lower:
            self.assertFails(*expected, f"but {lower} is a", args=self.release(lower))
        self.assertPasses(*self.release(level))

    def unscored(self, c):
        for key in ("value", "error_category"):
            c.pop(key, None)
        c.update(expected=None, ambiguity="unclear")

    def test_no_manifest_change_fits_a_patch(self):
        self.assertNeeds(self.PATCH)

    def test_informative_changes_fit_a_patch(self):
        def change(c):
            c.update(rule="reworded", note="more context", error_category=["path_trailing_slash"],
                     clauses=[clause("2.2", TRAILING)])
        self.edit_case("V-TST-003", change)
        self.edit(lambda m: m["error_categories"].pop("scheme"))
        self.assertNeeds(self.PATCH)

    def test_spec_pin_move_fits_a_patch(self):
        self.edit(lambda m: m["spec"].update(commit=COMMIT_2, document_blob=BLOB_2))
        self.assertNeeds(self.PATCH)

    def test_added_scored_case_needs_a_minor(self):
        self.add_case()
        self.assertNeeds(self.MINOR, "V-TST-009: added (scored) needs a MINOR")

    def test_new_manifest_needs_a_minor(self):
        self.write_manifest("other", sample_manifest("other", "V-OTH"))
        self.assertNeeds(self.MINOR, "V-OTH-001: added (scored) needs a MINOR")

    def test_newly_scored_case_needs_a_minor(self):
        def change(c):
            del c["ambiguity"]
            c.update(expected="reject", error_category=["path_trailing_slash"])
        self.edit_case("V-TST-005", change)
        self.assertNeeds(self.MINOR, "V-TST-005: now scored needs a MINOR")

    def test_retired_scored_case_needs_a_major(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("retired", "superseded"))
        self.assertNeeds(self.MAJOR, "V-TST-001: retired needs a MAJOR")

    def test_changed_expectation_needs_a_major(self):
        def reject(c):
            del c["value"]
            c.update(expected="reject", error_category=["trust_domain_char"])
        for label, change in (("reject", reject), ("null", self.unscored)):
            with self.subTest(label):
                self.setUp()
                self.edit_case("V-TST-006", change)
                self.assertNeeds(self.MAJOR, "V-TST-006: expected and value changed needs a MAJOR")

    def test_changed_value_needs_a_major(self):
        self.add_bundle_operation()
        git(self.root, "commit", "--quiet", "-am", "bundle")
        git(self.root, "tag", "--force", "v1.0.0")
        self.edit_case("V-TST-010", lambda c: c.__setitem__("value", {"keys": "b"}))
        self.assertNeeds(self.MAJOR, "V-TST-010: value changed needs a MAJOR")

    def test_changed_basis_of_a_scored_case_needs_a_major(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("basis", "optional"))
        self.assertNeeds(self.MAJOR, "V-TST-001: basis changed needs a MAJOR")

    def test_format_version_change_needs_a_major(self):
        self.edit_schema(lambda s: s["properties"].__setitem__("format_version", {"enum": [1, 2]}))
        self.edit(lambda m: m.__setitem__("format_version", 2))
        self.assertNeeds(self.MAJOR, "vectors/sample.json: format_version changed needs a MAJOR")

    def test_first_major_after_v0(self):
        git(self.root, "tag", "v0.6.0")
        self.edit_case("V-TST-001", lambda c: c.__setitem__("retired", "superseded"))
        self.assertFails("needs a MAJOR", args=self.release("v0.7.0", "v0.6.0"))
        # The repository's v1.0.0 is the release being prepared here.
        self.assertPasses(*self.release("v1.0.0", "v0.6.0"))

    def test_retired_case_that_changes_again_fits_a_patch(self):
        self.edit_case("V-TST-008", lambda c: c.__setitem__("basis", "optional"))
        self.assertNeeds(self.PATCH)

    def test_changes_the_table_does_not_settle_are_listed(self):
        def add_unscored():
            self.add_case()
            self.edit_case("V-TST-009", self.unscored)
        forms = {
            "vectors/sample.json: V-TST-009: added (unscored)": add_unscored,
            "vectors/sample.json: V-TST-005: retired (unscored)": lambda: self.edit_case(
                "V-TST-005", lambda c: c.__setitem__("retired", "superseded")),
            "vectors/sample.json: V-TST-005: basis changed (unscored)": lambda: self.edit_case(
                "V-TST-005", lambda c: c.__setitem__("basis", "optional")),
            "schema/vectors.schema.json: changed": lambda: self.edit_schema(
                lambda s: s.__setitem__("title", "Reworded")),
        }
        for line, change in forms.items():
            with self.subTest(line):
                self.setUp()
                change()
                for version in (self.PATCH, self.MINOR):
                    out = self.assertPasses(*self.release(version))
                    self.assertIn(f"doesn't settle whether {version} is enough", out)
                    self.assertIn(f"  {line}\n", out)
                # No version could be too low.
                self.assertNotIn("doesn't settle", self.assertPasses(*self.release(self.MAJOR)))

    def test_without_release_the_comparison_stays_a_report(self):
        self.edit_case("V-TST-001", lambda c: c.__setitem__("retired", "superseded"))
        out = self.assertPasses("--since", "v1.0.0")
        self.assertIn("V-TST-001: retired", out)
        self.assertNotIn("MAJOR", out)

    def test_with_since_release(self):
        self.add_case()
        git(self.root, "commit", "--quiet", "-am", "case")
        self.assertFails("needs a MINOR", args=["--since-release", "--release", self.PATCH])
        self.assertPasses("--since-release", "--release", self.MINOR)

    def test_usage_errors(self):
        git(self.root, "tag", "v1.1.0")
        git(self.root, "tag", "preview")
        forms = {
            "no comparison": (["--release", self.PATCH], "needs the previous release"),
            "no previous release": (["--since-release", "--release", self.PATCH],
                                    "needs the previous release"),
            "since isn't a release": (self.release(self.PATCH, "preview"),
                                      "needs the previous release"),
            "not a version": (self.release("1.0.1"), "is not a vMAJOR.MINOR.PATCH version"),
            "same version": (self.release("v1.0.0"), "is not after v1.0.0"),
            "older version": (self.release("v0.9.0"), "is not after v1.0.0"),
            # Compared with v1.0.0 it would pass as a MINOR, but it is a PATCH.
            "skips a release": (self.release("v1.1.1"), "comes after v1.1.0"),
        }
        for label, (args, message) in forms.items():
            with self.subTest(label):
                self.assertFails(message, args=args, code=2)


class PreviousReleaseTest(unittest.TestCase):
    """The tag --since-release compares with."""

    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo)
        git(self.repo, "init", "--quiet", "-b", "main")
        self.commits = 0

    def commit(self, *tags):
        # Distinct messages, so commits made within the same second differ.
        self.commits += 1
        git(self.repo, "commit", "--quiet", "--allow-empty", "-m", f"commit {self.commits}")
        for tag in tags:
            git(self.repo, "tag", tag)

    def previous(self):
        return check.previous_release(self.repo)

    def test_highest_release_wins_over_the_closest(self):
        self.commit("v0.10.0")
        self.commit("v0.9.0")
        self.commit()
        self.assertEqual(self.previous(), "v0.10.0")

    def test_only_exact_release_tags_count(self):
        self.commit("v0.1.0")
        self.commit("v0.2.0-rc.1", "vectors-preview", "v0.3", "v1.0.0.1", "V2.0.0", "v02.0.0")
        self.commit()
        self.assertEqual(self.previous(), "v0.1.0")

    def test_tag_push_compares_with_the_release_before_it(self):
        self.commit("v0.1.0")
        self.commit("v0.2.0")
        self.assertEqual(self.previous(), "v0.1.0")

    def test_merge_commit_follows_its_first_parent(self):
        self.commit("v0.1.0")
        git(self.repo, "checkout", "--quiet", "-b", "feature")
        self.commit("v0.3.0")
        git(self.repo, "checkout", "--quiet", "main")
        self.commit("v0.2.0")
        git(self.repo, "merge", "--quiet", "--no-ff", "-m", "merge", "feature")
        self.assertEqual(len(git(self.repo, "rev-list", "--parents", "-n", "1", "HEAD").split()), 3)
        self.assertEqual(self.previous(), "v0.2.0")

    def test_no_release_tag(self):
        self.commit("vectors-preview")
        self.commit()
        self.assertIsNone(self.previous())

    def test_root_commit(self):
        self.commit("v0.1.0")
        self.assertIsNone(self.previous())

    def test_git_failure_is_an_error(self):
        self.commit("v0.1.0")
        self.commit()
        real = check.git
        for failing in ("rev-list", "tag"):
            with self.subTest(failing):
                def git_failing(repo, *args):
                    return (False, b"") if args[0] == failing else real(repo, *args)
                with mock.patch.object(check, "git", git_failing):
                    with self.assertRaises(LookupError):
                        self.previous()


class SinceReleaseTest(CheckTestCase):
    """--since-release runs the whole check, compared with the previous release."""

    def setUp(self):
        super().setUp()
        git(self.root, "init", "--quiet", "-b", "main")
        git(self.root, "add", "-A")
        git(self.root, "commit", "--quiet", "-m", "corpus")
        git(self.root, "tag", "v1.0.0")

    def commit(self):
        git(self.root, "commit", "--quiet", "--allow-empty", "-m", "next")

    def test_compares_with_the_previous_release(self):
        self.commit()
        self.edit_case("V-TST-001", lambda c: c.__setitem__("basis", "recommended"))
        out = self.assertPasses("--since-release")
        self.assertIn("Comparing with v1.0.0", out)
        self.assertIn("V-TST-001: basis mandatory -> recommended", out)

    def test_published_case_change_fails(self):
        self.commit()
        self.edit(lambda m: m["cases"].pop(3))
        self.assertFails("V-TST-004", "deleted", args=["--since-release"])

    def test_without_a_release_checks_without_comparison(self):
        out = self.assertPasses("--since-release")
        self.assertIn("No release tag before HEAD", out)

    def test_malformed_manifest_fails_without_a_release(self):
        self.write_text("vectors/sample.json", "{\n")
        self.assertFails("vectors/sample.json: invalid JSON", args=["--since-release"])

    def test_git_failure_fails(self):
        self.commit()
        real = check.git

        def git_failing(repo, *args):
            return (False, b"") if args[0] == "tag" else real(repo, *args)
        with mock.patch.object(check, "git", git_failing):
            self.assertFails("--since-release", args=["--since-release"], code=2)

    def test_corpus_outside_git_is_a_usage_error(self):
        shutil.rmtree(self.path(".git"))
        self.assertFails("--since-release", args=["--since-release"], code=2)

    def test_since_and_since_release_together_are_a_usage_error(self):
        self.assertFails(args=["--since", "v1.0.0", "--since-release"], code=2)


class ShippedSchemaTest(unittest.TestCase):

    def test_schema_is_valid(self):
        import jsonschema
        with open(SCHEMA) as f:
            jsonschema.Draft202012Validator.check_schema(json.load(f))

    def test_patterns_use_syntax_every_engine_supports(self):
        # Tools read the schema with ECMA-262, Python re and Go RE2 regexes.
        # RE2 has no lookaround, backreferences or atomic groups, and ECMA-262
        # has no inline flags or \A, \Z and \z.
        unsupported = re.compile(r"\(\?[=!<>a-zA-Z]|\\[1-9AZz]")
        with open(SCHEMA) as f:
            schema = json.load(f)
        patterns = []

        def walk(node):
            if isinstance(node, dict):
                if isinstance(node.get("pattern"), str):
                    patterns.append(node["pattern"])
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)

        walk(schema)
        self.assertGreaterEqual(len(patterns), 7)
        self.assertEqual([p for p in patterns if unsupported.search(p)], [])

    def test_every_property_is_described(self):
        with open(SCHEMA) as f:
            schema = json.load(f)
        missing = []

        # Conditional rules narrow properties that are described elsewhere.
        def walk(node, where):
            if isinstance(node, list):
                for i, sub in enumerate(node):
                    walk(sub, f"{where}/{i}")
            elif isinstance(node, dict):
                for name, sub in node.get("properties", {}).items():
                    if "description" not in sub:
                        missing.append(f"{where}/properties/{name}")
                for key, sub in node.items():
                    if key not in ("if", "then", "not"):
                        walk(sub, f"{where}/{key}")

        walk(schema, "")
        self.assertIn("description", schema)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
