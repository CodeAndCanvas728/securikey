import base64
import re
import time
import unittest
import urllib.parse
from unittest import mock

from securikey import redact as redact_mod
from securikey.redact import PEM_RE, _signature, find, known_forms, redact, redact_obj

# The fakes below are assembled from parts, so that the file itself does not
# contain a string the CI secret scan would flag. The CI scans every file.
GH = "ghp_" + "a1B2c3D4e5" * 4  # 44 chars, GitHub token format (fake)
AWS = "AKIA" + "IOSFODNN7EXAMPLE"
SLACK = "xoxb-" + "1234567890-abcdefghij"
JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
PEM_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_PLAIN = "-----BEGIN " + "PRIVATE KEY-----"
PEM_OPENSSH = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
PEM_END = "-----END " + "RSA PRIVATE KEY-----"
STORED = {"deploy_key": "s3cr3t-Deploy-Value-42"}


class PatternTest(unittest.TestCase):
    def test_an_anthropic_key_after_a_hyphen_is_still_found(self):
        self.assertEqual(find("ANTHROPIC-sk-ant-api03-" + "A" * 40, {}), ["anthropic"])

    def test_hyphenated_slugs_are_not_openai_keys(self):
        slug = "feature/task-s" + "k-update-the-quarterly-report-generator-v2"  # assembled: CI scans for the old pattern
        self.assertEqual(find("git checkout " + slug, {}), [])
        for other in ("feat_sk-update-the-quarterly-report-generator-v2",):
            self.assertEqual(find("git switch " + other, {}), [], other)
        key = "sk-" + "Ab1" * 15
        for text in ("key " + key, "OPENAI_API_KEY=" + key, '{"k": "' + key + '"}'):
            self.assertEqual(find(text, {}), ["openai"], text)

    def test_a_run_of_jwt_starts_takes_linear_time(self):
        # Every `-` before `eyJ` used to start a new match attempt inside the same run (quadratic): 160 KB
        # took 8 s, past the hook timeout.
        start = time.monotonic()
        self.assertEqual(find("-eyJ" * 100000, {}), [])
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual(find("token=" + JWT, {}), ["jwt"])

    def test_the_private_key_patterns_are_linear_on_a_long_run_of_the_literal(self):
        # A character class that could also match "PRIVATE KEY" made this quadratic: 93 KB took 1 s.
        import re
        from securikey import runfilter
        run = "PRIVATE KEY " * 40000  # 480 KB
        for rx, text in ((re.compile(PEM_RE), "-----BEGIN " + run), (runfilter.PEM_BEGIN, "-----BEGIN " + run),
                         (runfilter.PEM_END, "-----END " + run)):
            start = time.monotonic()
            rx.search(text)
            self.assertLess(time.monotonic() - start, 1, rx.pattern[:30])
        start = time.monotonic()
        find("-----BEGIN " + run, {})
        self.assertLess(time.monotonic() - start, 2)

    def test_extra_spaces_in_a_private_key_header_do_not_hide_it(self):
        # Spaces are a token of their own in the pattern, so this stays linear (see the timing test above).
        run = "PRIVATE  KEY " * 40000
        start = time.monotonic()
        find("-----BEGIN " + run, {})
        self.assertLess(time.monotonic() - start, 2)
        for begin, end in (("-----BEGIN " + " RSA  PRIVATE   KEY ----- ", "-----END " + " RSA  PRIVATE   KEY -----"),
                           ("-----BEGIN " + "  PRIVATE KEY-----", "-----END " + "  PRIVATE KEY-----"),
                           ("-----BEGIN " + "PGP  PRIVATE KEY   BLOCK-----", "-----END " + "PGP  PRIVATE KEY   BLOCK-----")):
            text = "x %s\nQUJDREVGR0hJSktM\n%s\ny" % (begin, end)
            self.assertEqual(find(text, {}), ["private_key"], begin)
            self.assertEqual(redact(text, {})[0], "x [redacted:private_key]\ny", begin)

    def test_the_ci_scan_flags_every_header_the_redactor_treats_as_a_key(self):
        from ci import scan_secrets
        for label in ("RSA PRIVATE KEY", "PRIVATE KEY", "SSH2 ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK",
                      " RSA  PRIVATE   KEY ", "  PRIVATE KEY"):
            header = "-----BEGIN " + label + "-----"
            self.assertTrue(any(re.search(rx, header) for rx in scan_secrets.PATTERNS), label)
        self.assertFalse(any(re.search(rx, "-----BEGIN " + "PGP PUBLIC KEY BLOCK-----") for rx in scan_secrets.PATTERNS))

    def test_every_private_key_armor_header_is_found(self):
        for label in ("RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "SSH2 ENCRYPTED PRIVATE KEY",
                      "PGP PRIVATE KEY BLOCK"):
            text = "x -----BEGIN " + label + "-----\nQUJDREVGR0hJSktM\n-----END " + label + "-----\ny"
            self.assertEqual(find(text, {}), ["private_key"], label)
            self.assertEqual(redact(text, {})[0], "x [redacted:private_key]\ny", label)
        self.assertEqual(find("-----BEGIN " + "PGP PUBLIC KEY BLOCK-----\nabc\n", {}), [])  # a public key is not secret

    def test_provider_tokens_are_found(self):
        cases = {"github": GH, "aws_access_key": AWS, "anthropic": "sk-ant-" + "x" * 30,
                 "slack": SLACK, "private_key": PEM_OPENSSH, "jwt": JWT}
        for kind, token in cases.items():
            self.assertEqual(find("x %s y" % token, {}), [kind], kind)

    def test_ordinary_long_strings_are_not_secrets(self):
        # the v1 scanner flagged all of these (32+ character heuristic)
        benign = ["git show 5bdd55aaa355a3484c7ebb47e74f559e08d258ca",
                  "396af541-9e08-45d2-a870-3f8162901d4a",
                  "/home/dev/projects/some-project-name/src/components/Button.tsx",
                  "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]
        for text in benign:
            self.assertEqual(find(text, {}), [], text)


PEM = """%s
MIIEowIBAAKCAQEAwSecretBase64BodyLineHereAAAAAAAAAAAA
BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
%s""" % (PEM_HEADER, PEM_END)


class PrivateKeyTest(unittest.TestCase):
    def test_the_whole_pem_block_is_redacted_not_only_the_header(self):
        # The body is the key: anyone can prepend a standard header to it.
        text, labels = redact(PEM, {})
        self.assertEqual(labels, ["private_key"])
        self.assertNotIn("MIIEowIBAAKCAQEAwSecretBase64BodyLineHere", text)
        self.assertNotIn("BBBBBBBB", text)
        self.assertIn("[redacted:private_key]", text)

    def test_a_truncated_key_is_redacted_to_the_end_of_its_body(self):
        text, labels = redact("%s\nMIIESecretBodyLine\n" % PEM_HEADER, {})
        self.assertEqual(labels, ["private_key"])
        self.assertNotIn("MIIESecretBodyLine", text)

    def test_a_body_whose_last_line_has_no_newline_is_redacted(self):
        # a file read with `head -c 400` ends wherever it ends
        text, labels = redact("%s\nMIIESecretBodyAAAA\nBBBBBBBBBBBBBBBB" % PEM_HEADER, {})
        self.assertEqual(labels, ["private_key"])
        self.assertNotIn("MIIESecretBodyAAAA", text)
        self.assertNotIn("BBBBBBBBBBBBBBBB", text)

    def test_a_json_escaped_key_is_redacted(self):
        # the key arrives inside an already-serialised string, so the line
        # breaks are the two characters \ and n
        escaped = ("%s\\nMIIESecretBodyAAAA\\nBBBBBBBBBBBBBBBB\\n%s"
                   % (PEM_HEADER, PEM_END))
        text, labels = redact(escaped, {})
        self.assertEqual(labels, ["private_key"])
        self.assertNotIn("MIIESecretBodyAAAA", text)
        self.assertNotIn("BBBBBBBBBBBBBBBB", text)

    def test_a_key_body_is_redacted_whatever_shape_it_arrives_in(self):
        shapes = {
            "a tail shorter than four characters": "%s\nMIIESecretBody\nAB" % PEM_HEADER,
            "flattened onto one line": PEM_PLAIN + "MIIESecretBodyAAAA",
            "with RFC 1423 pre-headers": ("%s\nProc-Type: 4,ENCRYPTED\n"
                                         "DEK-Info: DES-EDE3-CBC,1234ABCD\n\nMIIESecretBody\n%s"
                                         % (PEM_HEADER, PEM_END)),
            "interrupted by a non-base64 byte": "%s\nMIIESecret%%Body\n" % PEM_HEADER,
        }
        for name, text in shapes.items():
            out, labels = redact(text, {})
            self.assertEqual(labels, ["private_key"], name)
            self.assertNotIn("MIIESecret", out, name)
            self.assertEqual(out.count("[redacted:private_key]"), 1, name)

    def test_a_key_body_does_not_leak_through_a_tool_response(self):
        response = {"stdout": PEM, "stderr": "", "interrupted": False, "isImage": False}
        out, labels = redact_obj(response, {})
        self.assertEqual(set(out), set(response))
        self.assertNotIn("MIIEowIBAAKCAQEAwSecretBase64BodyLineHere", repr(out))
        self.assertIn("[redacted:private_key]", out["stdout"])


class KnownValueTest(unittest.TestCase):
    def test_stored_value_and_its_encodings_are_redacted_by_name(self):
        value = STORED["deploy_key"]
        for form in (value, base64.b64encode(value.encode()).decode(), urllib.parse.quote(value, safe="")):
            text, labels = redact("before %s after" % form, STORED)
            self.assertEqual(labels, ["deploy_key"])
            self.assertNotIn(form, text)
            self.assertIn("[securikey:deploy_key]", text)

    def test_short_stored_values_are_ignored(self):
        self.assertEqual(find("the value is true", {"flag": "true"}), [])

    def test_shape_is_kept_and_no_value_survives(self):
        obj = {"stdout": "token=%s" % GH, "stderr": "", "interrupted": False, "n": [STORED["deploy_key"], 3]}
        out, labels = redact_obj(obj, STORED)
        self.assertEqual(set(out), set(obj))
        self.assertEqual(out["interrupted"], False)
        self.assertEqual(labels, ["deploy_key", "github"])
        self.assertNotIn(GH, repr(out))
        self.assertNotIn(STORED["deploy_key"], repr(out))

    def test_a_secret_in_a_dict_key_is_redacted_too(self):
        out, labels = redact_obj({STORED["deploy_key"]: "value"}, STORED)
        self.assertNotIn(STORED["deploy_key"], repr(out))
        self.assertIn("[securikey:deploy_key]", repr(out))
        self.assertEqual(labels, ["deploy_key"])

    def test_two_keys_that_redact_to_the_same_marker_do_not_collide(self):
        out, labels = redact_obj({STORED["deploy_key"]: 1, "x" + STORED["deploy_key"]: 2}, STORED)
        self.assertEqual(len(out), 2, out)
        self.assertEqual(sorted(out.values()), [1, 2])


class CountingText(str):
    """A text that counts how often it is searched for a known form."""

    searches = 0

    def __contains__(self, item):
        if len(item) == 1 or item in redact_mod.HINTS.values():
            return str.__contains__(self, item)  # the signature check or a pattern's hint, not a search
        CountingText.searches += 1
        return str.__contains__(self, item)


class SignatureFilterTest(unittest.TestCase):
    """A form can only be in a text that holds its signature character, so the forms that
    can't be in the payload are dropped once, and the rest are the only ones searched for."""

    VALUE = "Ab3-dEf9GhIjKlMnOpQrStUv"

    def test_a_form_whose_signature_character_is_absent_is_dropped(self):
        known = known_forms({"deploy_key": self.VALUE})
        self.assertEqual(known.in_text("a text without the character"), [])
        self.assertTrue(known.in_text("a text with a - in it"))

    def test_a_dropped_form_is_never_searched_for(self):
        known = known_forms({"deploy_key": self.VALUE})
        text = CountingText("a text without the character")
        pairs = known.in_text(text)
        CountingText.searches = 0
        self.assertEqual(find(text, known=pairs), [])
        self.assertEqual(CountingText.searches, 0)

    def test_the_filter_never_drops_a_secret_that_is_in_the_text(self):
        value = STORED["deploy_key"]
        known = known_forms(STORED)
        self.assertTrue(any(form == value for form, _ in known.in_text("before %s after" % value)))
        text, labels = redact("before %s after" % value, STORED)
        self.assertEqual(labels, ["deploy_key"])
        self.assertNotIn(value, text)

    def test_the_signature_is_the_rarest_character_of_the_form(self):
        known = known_forms({"k": self.VALUE})
        self.assertEqual(known.signatures[self.VALUE], "-")
        self.assertEqual(_signature("abcdefghijklmno"), "a")  # nothing rare in it
        self.assertEqual(_signature("abc123def"), "1")  # a digit before a letter


class TierTest(unittest.TestCase):
    """Two tiers: PATTERNS act everywhere (find), OUTPUT_PATTERNS only mask output (redact)."""

    STUB = {"stub": re.compile(r"hunter-pw=(?P<secret>[a-z]{6,12})")}

    def test_an_output_only_pattern_masks_in_redact_but_is_not_found(self):
        with mock.patch.dict(redact_mod._COMPILED_OUTPUT, self.STUB):
            text = "login hunter-pw=abcdefgh ok"
            self.assertEqual(find(text, {}), [])
            self.assertEqual(redact(text, {}), ("login hunter-pw=[redacted:stub] ok", ["stub"]))

    def test_without_a_secret_group_the_whole_match_is_replaced(self):
        with mock.patch.dict(redact_mod._COMPILED_OUTPUT, {"stub": re.compile(r"whole-[a-z]{6}")}):
            self.assertEqual(redact("a whole-abcdef b", {}), ("a [redacted:stub] b", ["stub"]))

    def test_a_stand_in_value_is_left_and_not_labelled(self):
        with mock.patch.dict(redact_mod._COMPILED_OUTPUT, {"stub": re.compile(r"pw=(?P<secret>\S{3,40})")}):
            for stand_in in ("$DB_PASS", "${X}", "<secret>", "%(pw)s", "*****", "xxxxxx", "changeme",
                             "[securikey:db]", "[redacted:stub]", "${X:-dflt}", "{{pw}}", "$db_pass"):
                self.assertEqual(redact("pw=" + stand_in, {}), ("pw=" + stand_in, []), stand_in)

    def test_a_value_that_only_starts_like_a_stand_in_is_masked(self):
        with mock.patch.dict(redact_mod._COMPILED_OUTPUT, {"stub": re.compile(r"pw=(?P<secret>\S{3,40})")}):
            for real in ("*S3cr3t-Xq9", "%2Bab12cd34", "$ecr3t-Xq9z", "UPPER_CASE_SECRET", "<p@ss>word", "$Pr0dSecret99", "$(Xq9secret1234", "$(cat", "$(cmd)", "`abc123secretvalue", "`cmd`", "x" * 2 + "yz"):
                self.assertEqual(redact("pw=" + real, {}), ("pw=[redacted:stub]", ["stub"]), real)

    def test_a_header_under_its_own_key_is_masked_in_a_structured_result(self):
        value = {"headers": {"Authorization": "Basic dXNlcjpwYXNzd29yZA==", "Accept": "text/html"}}
        out, labels = redact_obj(value, {})
        self.assertEqual(out["headers"], {"Authorization": "Basic [redacted:auth_basic_value]", "Accept": "text/html"})
        self.assertEqual(labels, ["auth_basic_value"])

    def test_the_lower_cased_copy_is_made_once_per_text(self):
        text = "x" * 1000
        with mock.patch.object(redact_mod, "HINTS", {"a": "zz", "b": "yy", "c": "xx"}), \
                mock.patch.object(redact_mod, "_CASE_BLIND", {"a", "b", "c"}):
            cache = {}
            for kind in ("a", "b", "c"):
                redact_mod._hinted(kind, text, cache)
            self.assertIs(cache["text"], text)
            first = cache["lower"]
            redact_mod._hinted("a", text, cache)
            self.assertIs(cache["lower"], first)

    def test_patterns_false_leaves_the_output_tier_off_too(self):
        with mock.patch.dict(redact_mod._COMPILED_OUTPUT, self.STUB):
            self.assertEqual(redact("hunter-pw=abcdefgh", {}, patterns=False), ("hunter-pw=abcdefgh", []))

    def test_a_pattern_whose_hint_is_absent_is_not_run(self):
        rx = mock.MagicMock()
        with mock.patch.dict(redact_mod._COMPILED_OUTPUT, {"stub": rx}), \
                mock.patch.dict(redact_mod.HINTS, {"stub": "needle-"}):
            redact("nothing to see", {})
            self.assertEqual(rx.mock_calls, [])
        shared = mock.MagicMock()
        with mock.patch.dict(redact_mod._COMPILED, {"stub": shared}), \
                mock.patch.dict(redact_mod.HINTS, {"stub": "needle-"}):
            find("nothing to see", {})
            self.assertEqual(shared.mock_calls, [])

    def test_every_hint_is_in_a_known_kind(self):
        known = set(redact_mod.PATTERNS) | set(redact_mod.OUTPUT_PATTERNS)
        self.assertLessEqual(set(redact_mod.HINTS), known)


if __name__ == "__main__":
    unittest.main()
