"""The hide/keep corpus for the token patterns. It is the contract: a change to a pattern has to keep every
HIDE row masked and every KEEP row untouched. Shapes are adapted from secret-box (MIT, ray-amjad/claude-code-mods).

The fakes are assembled from parts so this file holds no string the CI secret scan matches.
"""
import re
import time
import unittest
from unittest import mock

from securikey import redact as redact_mod
from securikey.redact import find, redact

ORIGINAL_NINE = {"github", "anthropic", "openai", "aws_access_key", "slack", "stripe", "google_api_key", "jwt",
                 "private_key"}  # the token patterns before 3.10.0
HIDE = []  # (kind, text, secret): the text is masked, `kind` is among the labels, `secret` is gone
KEEP = []  # (label, text): the text comes back unchanged, with no label


def hide(kind, text, secret):
    HIDE.append((kind, text, secret))


def keep(label, text):
    KEEP.append((label, text))


_gh = "gh" + "p_" + "a1B2c3D4e5" * 4
hide("github", "token " + _gh + " end", _gh)
_aws = "AK" + "IA" + "IOSFODNN7EXAMPLE"
hide("aws_access_key", "key=" + _aws, _aws)
_slack = "xox" + "b-" + "1234567890-abcdefghij"
hide("slack", "SLACK=" + _slack, _slack)

def B(n, alphabet="a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXyZ"):
    """n mixed-case letters and digits."""
    return (alphabet * (n // len(alphabet) + 1))[:n]


def H(n):
    """n lower-case hex digits."""
    return ("0123456789abcdef" * (n // 16 + 1))[:n]


UUID = "9e08a1b2-45d2-4a87-b3f8-162901d4a396"

# The exact provider formats (shared tier): found everywhere, so they also refuse a tool call or a prompt.
for kind, token in [
    ("slack_app", "xap" + "p-1-" + B(24)),
    ("stripe_client_secret", "pi_" + B(20) + "_sec" + "ret_" + B(24)),
    ("slack", "xox" + "e-1-" + B(30)),
    ("stripe_webhook", "whs" + "ec_" + B(32)),
    ("google_oauth", "ya2" + "9." + B(40)),
    ("google_client_secret", "GOCS" + "PX-" + B(28)),
    ("npm", "np" + "m_" + B(36)),
    ("digitalocean", "dop" + "_v1_" + H(64)),
    ("gitlab", "glp" + "at-" + B(20)),
    ("gitlab", "glr" + "t-" + B(24)),
    ("shopify", "shp" + "at_" + H(32)),
    ("sendgrid", "SG" + "." + B(22) + "." + B(43)),
    ("slack_webhook", "https://hooks.slack" + ".com/services/T01234567/B01234567/" + B(24)),
    ("discord_webhook", "https://discord" + ".com/api/webhooks/123456789012345678/" + B(40)),
    ("vercel_blob", "vercel_" + "blob_rw_" + B(16) + "_" + B(30)),
    ("tailscale", "tsk" + "ey-auth-" + B(30)),
    ("planetscale", "pscale" + "_tkn_" + B(40)),
    ("paddle", "pdl" + "_live_apikey_" + B(30)),
    ("pypi", "pyp" + "i-AgE" + B(60)),
    ("sentry", "sntr" + "ys_" + "ey" + "J" + B(60)),
    ("pinecone", "pcs" + "k_" + B(48)),
    ("heroku", "HRK" + "U-AA" + B(48)),
    ("docker", "dck" + "r_pat_" + B(30)),
    ("figma", "fig" + "d_" + B(36)),
    ("browserbase", "bb_" + "live_" + B(30)),
    ("supabase", "sb_" + "secret_" + B(30)),
    ("atlassian", "ATA" + "TT3" + B(110)),
    ("mapbox", "sk" + "." + "ey" + "J" + B(14) + "." + B(24)),
    ("huggingface", "h" + "f_" + B(34)),
    ("huggingface_org", "api" + "_org_" + B(34)),
    ("onepassword", "op" + "s_" + "ey" + "J" + B(60)),
    ("fly", "fm" + "2_" + B(60)),
    ("twitter", "AAAAAAAAAAA" + "AAAAAAAAAA" + B(10) + "%" + B(44)),
    ("e2b", "e2" + "b_" + H(40)),
    ("langsmith", "lsv" + "2_pt_" + H(32) + "_" + H(10)),
    ("axiom", "xa" + "at-" + UUID),
    ("tavily", "tvl" + "y-dev-" + B(36)),
    ("triggerdev", "tr" + "_dev_" + B(28)),
    ("telegram", "123456789" + ":A" + "A" + B(33)),
    ("age_key", "AGE-SEC" + "RET-KEY-1" + ("Q3ZY" * 15)[:58]),
    ("age_plugin_key", "AGE-PLU" + "GIN-YUBIKEY-1" + ("Q3ZY" * 10)),
    ("newrelic", "NR" + "AK-" + ("Q3ZY" * 8)[:30]),
    ("dynatrace", "dt0" + "c01." + ("Q3ZY" * 6)[:24] + "." + ("Q3ZY" * 16)[:64]),
    ("hubspot", "pa" + "t-na1-" + UUID),
    ("linear", "lin" + "_oauth_" + H(64)),
    ("shippo", "shi" + "ppo_live_" + H(40)),
    ("braintree", "access" + "_token$production$" + B(16).lower() + "$" + H(32)),
]:
    hide(kind, "export X=" + token + "\n", token)
    hide(kind, '{"k":"' + token + '"}', token)

# After a JSON-escaped newline, the key still counts as the start of a word.
_escaped = "glp" + "at-" + B(24)
hide("gitlab", "line1\\n" + _escaped, _escaped)

# Ordinary text that holds one of the prefixes but is not a key.
keep("quoted variable", 'export DB_PASSWORD="$DB_PASS" APP_PASSWORD="${PG_SECRET}"')
keep("quoted placeholder word", 'PASSWORD="changeme"')
keep("npm config var", "export npm_config_cache=/tmp/npm npm_config_loglevel=silent")
keep("hf hub function", "from huggingface_hub import hf_hub_download, hf_api")
keep("gl word", "the global glpat-less setup and glrt notes")
keep("whsec word", "set whsec_ to your webhook secret")
keep("tr word", "tr_dev_ is a prefix, not a key")
keep("sk word", "sk.eyJ is the start of a token")
keep("short fm", "fm2_ and fm1_ are prefixes")
keep("hex sha pairs", "commit 5bdd55aaa355a3484c7ebb47e74f559e08d258ca and 9e08a1b245d24a87b3f8162901d4a396")
keep("age word", "AGE-SECRET-KEY-1 is the prefix of an age key")
keep("a url", "https://hooks.example.com/services/health and https://discord.example.com/api/webhooks/list")
keep("pi id", "pi_3Abc is a payment intent id")
keep("telegram-like", "12345678:ABCdef is a short id")


keep("git sha", "git show 5bdd55aaa355a3484c7ebb47e74f559e08d258ca")
keep("uuid", "id 396af541-9e08-45d2-a870-3f8162901d4a")
keep("sha256 digest", "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
keep("npm integrity", "integrity sha512-" + "Ab1+" * 21 + "A==")
keep("kebab branch", "git checkout feature/task-s" + "k-update-the-quarterly-report-generator-v2")
keep("plain prose", "the password is stored in the keychain, see the README")


# The output-only tier: named credentials and weak-prefix vendor shapes. They are masked in output and
# never found by find(), so a false match hides a word but cannot refuse a command.
_pw = "hunter2" + "-Xq9"
for kind, text, secret in [
    ("url_password", "postgres://app:%s@db.internal:5432/main" % _pw, _pw),
    ("url_password", "redis://:%s@cache.internal:6379/0" % _pw, _pw),
    ("url_password", "postgres://app:%s@db_local:5432/main" % _pw, _pw),
    ("url_password", "redis://:%s@[::1]:6379/0" % _pw, _pw),
    ("url_password", "See (postgres://app:%s@db) for the config" % _pw, _pw),
    ("url_password", "urls=postgres://app:%s@db,postgres://app:%s@replica" % (_pw, _pw), _pw),
    ("url_password", "postgres://app:%s@db;next=1" % _pw, _pw),
    ("url_password", "postgres://app:%s@db!" % _pw, _pw),
    ("url_password", "postgres://app:%s@db: connection refused" % _pw, _pw),
    ("url_password", "postgres://" + "u" * 150 + ":%s@db/main" % _pw, _pw),
    ("url_password", "https://olduser:%s@host/p?mail=me@x.org" % _pw, _pw),
    ("url_password", "https://deploy:p@" + "ss-Xq9z@git.example.com/org/repo", "p@" + "ss-Xq9z"),
    ("url_password", "amqp://guest:%s@my-app_rabbit_1/vhost" % _pw, _pw),
    ("url_token", "git clone https://" + B(40) + "@git_host:8443/org/repo", B(40)),
    ("url_token", "git clone https://" + B(40) + "@dev.azure.com", B(40)),
    ("url_token", "https://" + B(40) + "@db;", B(40)),
    ("url_token", "(https://" + B(40) + "@db)", B(40)),
    ("url_token", "https://" + B(300) + "@h/x", B(300)),
    ("azure_client_secret", "secret Ab18Q~" + B(150), "Ab18Q~" + B(150)),
    ("password_quoted", 'export DB_PASSWORD="%s"' % _pw, _pw),
    ("password_squoted", "PGPASSWORD='%s' psql -h db" % _pw, _pw),
    ("password_squoted", "PGPASSWORD='Hunter2!\\' psql -h db", "Hunter2!\\"),
    ("password_quoted", 'DB_PASSWORD="abc%s\\\\"' % _pw, "abc" + _pw + "\\\\"),
    ("password_quoted", 'DB_PASSWORD="two words; and-%s"' % _pw, "two words; and-" + _pw),
    ("password_quoted", 'export DB_PASSWORD="it\'s-%s"' % _pw, "it's-" + _pw),
    ("password_squoted", "PGPASSWORD='pa\"ss-%s' psql" % _pw, 'pa"ss-' + _pw),
    ("password_quoted", 'DB_PASSWORD="it\\"s-%s"' % _pw, 'it\\"s-' + _pw),
    ("auth_basic", "Authorization: Basic " + "dXNlcjpw" * 100, "dXNlcjpw" * 100),
    ("auth_bearer", "Authorization: Bearer " + B(600), B(600)),
    ("auth_basic", "Authorization: Basic " + "dXNlcjpw" * 600, "dXNlcjpw" * 600),
    ("docker_auth", '{"auth":"' + "dXNlcjpw" * 600 + '"}', "dXNlcjpw" * 600),
    ("auth_bearer", "Authorization: Bearer " + B(6000), B(6000)),
    ("cli_password", "tool --password " + B(6000) + " go", B(6000)),
    ("password_assignment", "export DB_PASSWORD=" + B(6000), B(6000)),
    ("url_param", "?token=" + B(6000) + "&a=1", B(6000)),
    ("cli_password", "tool --password " + B(300) + " go", B(300)),
    ("password_assignment", "export DB_PASSWORD=" + B(300), B(300)),
    ("url_password", "DATABASE_URL=mysql://root:%s@127.0.0.1/app?ssl=1" % _pw, _pw),
    ("url_password", "git clone https://deploy:%s@git.example.com/org/repo.git" % _pw, _pw),
    ("password_assignment", "DB_PASSWORD=*S3cr3t-Xq9", "*S3cr3t-Xq9"),
    ("password_assignment", "PASSWORD=UPPER_CASE_SECRET", "UPPER_CASE_SECRET"),
    ("url_password", "DATABASE_URL=postgres://app:$Pr0d-Secret99@db.internal/main", "$Pr0d-Secret99"),
    ("url_param", "?token=%2B" + B(20), "%2B" + B(20)),
    ("url_password", "postgres://u:$Pr0dSecret99@h/x", "$Pr0dSecret99"),
    ("cli_password", "tool --password $(Xq9secret1234 x", "$(Xq9secret1234"),
    ("cli_password", "tool --password '$(Xq9secret1234)'", "$(Xq9secret1234)"),
    ("cli_password", "tool --token '`abc123secretvalue`'", "`abc123secretvalue`"),
    ("cli_password", "tool --token `abc123secretvalue", "`abc123secretvalue"),
    ("url_param", "?token=abc123def456.xyz789", "abc123def456.xyz789"),
    ("url_param", "?token=abc123def456ghi789!jkl", "abc123def456ghi789!jkl"),
    ("url_param", "?token=" + B(20) + ":tail*x&a=1", B(20) + ":tail*x"),
    ("url_param", "?sig=" + B(20) + "@host.example#frag", B(20) + "@host.example"),
    ("url_param", "(see ?api_key=" + B(20) + "(note)", B(20)),
    ("stripe_test", "STRIPE=sk" + "_test_" + B(24), "sk" + "_test_" + B(24)),
    ("auth_basic_value", "Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ("url_param", "?sig=" + "Ab1/" * 6 + " x", "Ab1/" * 6),
    ("cli_password", "mysql --password CORRECT_HORSE_99 -h db", "CORRECT_HORSE_99"),
    ("auth_bearer", "Authorization: Bearer GH7KQ2_MZ8VXW4PLR9TD", "GH7KQ2_MZ8VXW4PLR9TD"),
    ("url_token", "git clone https://" + B(40) + "@dev.azure.com/org/proj/_git/repo", B(40)),
    ("url_param", "GET /v1/items?id=7&api_key=" + B(32) + "&page=2", B(32)),
    ("url_param", "https://x.test/cb?access_token=" + B(24) + "#frag", B(24)),
    ("url_param", "https://x.test/f?sig=" + B(30) + "%3D", B(30) + "%3D"),
    ("cli_password", "mysql --host db --password " + _pw + " -e 'select 1'", _pw),
    ("cli_password", "tool --api-key=" + B(24) + " run", B(24)),
    ("cli_password", "deploy --token '" + B(30) + "'", B(30)),
    ("cli_userpass", "curl -u admin:" + _pw + " https://api.example.com/v1", _pw),
    ("mysql_password", "mysql -u root -p" + _pw + " app", _pw),
    ("password_assignment", "export DB_PASSWORD=" + _pw, _pw),
    ("password_assignment", "PGPASSWORD=" + _pw + " psql -h db", _pw),
    ("password_assignment", "jdbc:postgresql://db/x?user=a&password=" + _pw, _pw),
    ("pwd_param", "Server=db;Uid=app;Pwd=" + _pw + ";Database=x", _pw),
    ("password_assignment", "PASSWD=" + _pw, _pw),
    ("auth_bearer", "Authorization: Bearer " + B(36), B(36)),
    ("auth_basic", "Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==", "dXNlcjpwYXNzd29yZDEyMw=="),
    ("auth_basic", "AUTHORIZATION: Basic dXNlcjpwYXNzd29yZDEyMw==", "dXNlcjpwYXNzd29yZDEyMw=="),
    ("docker_auth", '{"auths":{"r.test":{"auth":"dXNlcjpwYXNzd29yZDEyMw=="}}}', "dXNlcjpwYXNzd29yZDEyMw=="),
    ("twilio_sk", "key SK" + H(32) + " end", "SK" + H(32)),
    ("twilio_auth", 'Client("AC' + H(32) + '", "' + H(32)[::-1] + '")', H(32)[::-1]),
    ("klaviyo", "key pk_" + B(34), "pk_" + B(34)),
    ("resend", "RESEND=re_" + B(8) + "_" + B(24), "re_" + B(8) + "_" + B(24)),
    ("airtable", "token pat" + B(14) + "." + H(64), "pat" + B(14) + "." + H(64)),
    ("databricks", "token dapi" + H(32), "dapi" + H(32)),
    ("mailchimp", "key " + H(32) + "-us12", H(32) + "-us12"),
    ("deepl", "auth key " + UUID + ":fx", UUID + ":fx"),
    ("azure_client_secret", "secret " + "Ab1" + "8Q" + "~" + B(34), "Ab18Q~" + B(34)),
    ("asana", "pat 1/" + "1234567890123/" + "4567890123456:" + H(32), "1/1234567890123/4567890123456:" + H(32)),
    ("launchdarkly_sdk", "key sdk-" + UUID, "sdk-" + UUID),
]:
    hide(kind, text, secret)

# Text that names a credential without holding one: a variable, a placeholder, a flag that names a file.
for label, text in [
    ("curl user with a variable", "curl -u admin:$API_TOKEN https://api.example.com"),
    ("flag with a quoted variable", 'mysql --password "$DB_PASS" -h db'),
    ("assignment of a template", "PASSWORD=${DB_PASSWORD} ./run"),
    ("url with the word password", "postgres://user:password@localhost/db"),
    ("url with a variable", "postgres://user:$DB_PASS@localhost/db and postgres://u:$db_pass@h/x"),
    ("url with a placeholder", "postgres://<user>:<password>@host/db"),
    ("url with a port, no password", "http://localhost:8080/path and https://example.com:443/x"),
    ("ssh url with a user", "ssh://git@github.com/org/repo.git and git@github.com:org/repo.git"),
    ("url with a user only", "postgres://user@db.internal:5432/main"),
    ("password in prose", "password: string, the password field is required"),
    ("password file flag", "tool --password-file ./pw --password-stdin"),
    ("short assignment", "password=ab and PASSWORD=x"),
    ("changeme", "export DB_PASSWORD=changeme"),
    ("query without a credential", "https://example.com/?page=2&sort=name&ref=main&token=abc"),
    ("param value all letters", "https://example.com/?api_key=" + "abcdefghijklmnopqrstuvwxyz"),
    ("bearer prose", "Bearer authentication is described below; a bearer token is sent in a header"),
    ("bearer variable", "Authorization: Bearer $TOKEN and Authorization: Bearer ${TOKEN}"),
    ("basic prose", "Basic Authentication is deprecated, use Basic authentication sparingly"),
    ("token flag with a variable", "gh --token $GITHUB_TOKEN"),
    ("email", "mail me at ops@example.com or a.b@c.io"),
    ("an already redacted value", "postgres://app:[redacted:url_password]@db and --token [securikey:gh]"),
    ("hex ids", "AC" + H(32) + " and an unrelated " + H(32)),
    ("sdk word", "sdk-core and api-gateway and sdk-" + "a" * 10),
]:
    keep(label, text)

# Whitespace between a name and its value must be a space or tab, never a line break: the run filter
# releases whole lines, and a pattern that spans two would match a token that is still arriving.
LINE_LOCAL = [
    "mysql --host db --password " + _pw + " -e 'select 1'",
    "curl -u admin:" + _pw + " https://api.example.com/v1",
    "Authorization: Bearer " + B(36),
    "Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==",
]


class CorpusTest(unittest.TestCase):
    def test_every_hide_row_is_masked(self):
        for kind, text, secret in HIDE:
            out, labels = redact(text, {})
            self.assertNotIn(secret, out, kind)
            self.assertIn(kind, labels, kind)

    def test_every_keep_row_is_untouched(self):
        for label, text in KEEP:
            self.assertEqual(redact(text, {}), (text, []), label)
            self.assertEqual(find(text, {}), [], label)

    def test_a_hide_row_of_the_output_tier_is_never_found(self):
        for kind, text, _ in HIDE:
            if kind in redact_mod.OUTPUT_PATTERNS:
                self.assertEqual(find(text, {}), [], kind)

    def test_a_name_and_its_value_split_by_a_line_break_are_not_matched(self):
        for text in LINE_LOCAL:
            split = text.replace(" ", "\n")
            self.assertEqual(redact(split, {}), (split, []), text)

    def test_a_stripe_test_key_is_masked_in_output_but_never_refused(self):
        key = "sk" + "_test_" + B(24)
        self.assertEqual(find("use " + key, {}), [])
        self.assertEqual(redact("use " + key, {}), ("use [redacted:stripe_test]", ["stripe_test"]))

    def test_a_megabyte_is_not_much_slower_than_with_the_original_nine_patterns(self):
        words = ["def", "return", "import", "self.value", "git", "checkout", "feature/task-update", "npm_config_cache=/tmp",
                 "5bdd55aaa355a3484c7ebb47e74f559e08d258ca", "https://example.com/a/b?x=1", "sha256:e3b0c44298fc1c14",
                 "\n", "--password-file", "token=abc", "a@b.co", "key: value"]
        state, picked = 1, []
        for _ in range(100_000):  # a fixed pseudo-random order, so the sample is the same on every run
            state = (state * 1103515245 + 12345) % 2 ** 31
            picked.append(words[state % len(words)])
        sample = " ".join(picked)[:1_000_000]

        def best(fn):
            times = []
            for _ in range(3):
                start = time.perf_counter()
                fn()
                times.append(time.perf_counter() - start)
            return min(times)

        nine = {kind: rx for kind, rx in redact_mod._COMPILED.items() if kind in ORIGINAL_NINE}
        with mock.patch.object(redact_mod, "_COMPILED", nine), mock.patch.object(redact_mod, "_COMPILED_OUTPUT", {}):
            base_find, base_redact = best(lambda: find(sample, {})), best(lambda: redact(sample, {}))
        # Measured on 2026-12-07: about 1.3x for find and 2.6x for redact. The bounds leave room for a noisy runner.
        self.assertLess(best(lambda: find(sample, {})), base_find * 4 + 0.02)
        self.assertLess(best(lambda: redact(sample, {})), base_redact * 5 + 0.02)

    def test_the_ci_scan_flags_every_shared_tier_hide_row(self):
        from ci import scan_secrets
        for kind, _, secret in HIDE:
            if kind in redact_mod.PATTERNS:
                self.assertTrue(any(re.search(rx, secret) for rx in scan_secrets.PATTERNS), kind)

    def test_every_pattern_is_linear_on_a_long_run_of_its_hint(self):
        for kind in {**redact_mod.PATTERNS, **redact_mod.OUTPUT_PATTERNS}:
            hint = redact_mod.HINTS.get(kind)
            if not hint:
                continue
            for text in (hint * (100_000 // len(hint)), (hint + "a") * (100_000 // (len(hint) + 1)),
                         (hint + " ") * (100_000 // (len(hint) + 1))):
                start = time.perf_counter()
                redact(text, {})
                self.assertLess(time.perf_counter() - start, 0.5, kind)

    def test_every_pattern_is_linear_on_repeated_tokens(self):
        # A whole token, and a token with its tail cut off, repeated: the bounded bodies must not be
        # re-scanned from every start.
        for kind, _, secret in HIDE:
            for unit in (secret, secret[:-3], secret + " ", secret[: len(secret) // 2]):
                text = unit * (100_000 // len(unit))
                start = time.perf_counter()
                redact(text, {})
                self.assertLess(time.perf_counter() - start, 0.5, kind)

    def test_the_separator_heavy_patterns_are_linear_on_adversarial_runs(self):
        # A body class that also holds the separator (`[A-Za-z0-9._-]{0,60}[_.-]` before `password=`, `key=`)
        # is the shape that went exponential once. It is bounded here; these inputs would show if it were not.
        runs = ["&" + "a-" * 50000, "?" + "a." * 50000, "a_" * 50000 + "password", "DB_" * 33000 + "=x",
                "-" * 100000, "://" * 33000, "x://a:" * 16000, "x://" + "a:" * 50000, "Bearer " * 14000,
                "password=" * 11000, "--password " * 9000, "authorization: Basic " * 5000, "-u a:" * 20000,
                "curl " * 20000, "curl -u " * 12000, "curl -u " + "a" * 100000,
                "x://a:@a" * 10000, "x://a:" + "@a" * 50000, "x://a:@" + "a" * 100000, "x://a:" * 16000 + "@h",
                "https://" + "a1" * 50000 + "@", "https://" + "a1" * 50000 + "@h",
                "Authorization: Basic " + "a" * 100000 + "====", "Authorization: Basic " + "Ab1/" * 25000,
                "--password " + "a" * 100000, "Bearer " + "a1" * 50000, "DB_PASSWORD=" + "a" * 100000,
                "?token=" + "a1" * 50000, "?token=" + "a1" * 50000 + "(", "curl -u " + "a:" * 50000, "mysql " * 16000, "AC" + "0" * 99000, "1/" + "1" * 99000,
                "?key=" + "a1" * 50000, "https://" + "a1" * 50000, "a" * 100000 + "Q~"]
        for text in runs:
            start = time.perf_counter()
            redact(text, {})
            self.assertLess(time.perf_counter() - start, 0.5, text[:20])


if __name__ == "__main__":
    unittest.main()
