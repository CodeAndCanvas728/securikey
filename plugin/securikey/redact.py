"""Find and redact secrets in text. Results name what was found; they never contain a secret value.

Two detectors:
- known values: exact matches of stored secrets (plus their base64 and URL-encoded forms), no false positives;
- patterns: high-confidence formats of common provider tokens, for secrets that were never stored.
"""
import base64
import re
import urllib.parse

MIN_SECRET_LEN = 8  # shorter stored values would redact ordinary words

# A PEM private key, whole. The header is matched and then everything up to
# the END line is consumed, because the body is the key and anyone can put it
# under a standard header. The body may span lines, may be JSON-escaped, may
# carry RFC 1423 pre-headers, and may end mid-line, so it is not matched
# shape by shape: a header means everything after it is redacted.
# The header is whole words, then the literal (RSA, EC, OPENSSH, SSH2 ENCRYPTED, PGP ... BLOCK). A character
# class that could also match the literal made a long run of "PRIVATE KEY " quadratic.
# Runs of spaces are their own token (` +`), never part of a class that can also match a word, so extra
# spaces are tolerated and the match stays linear.
PEM_HEADER = r"(?:[A-Z0-9]+ +)*PRIVATE +KEY(?: +BLOCK)? *-----"
PEM_RE = r"-----BEGIN +" + PEM_HEADER + r"[\s\S]*?(?:-----END +" + PEM_HEADER + r"|$)"

PATTERNS = {
    "github": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})",
    "anthropic": r"\bsk-ant-[A-Za-z0-9_-]{20,}",
    # Not after a letter, digit, underscore or hyphen: `task-sk-update-the-…` is a branch name, not a key.
    "openai": r"(?<![A-Za-z0-9_-])sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}",
    "aws_access_key": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "slack": r"\bxox[abposre]-[A-Za-z0-9-]{10,}",
    "stripe": r"\b[rs]k_live_[A-Za-z0-9]{20,}",
    "google_api_key": r"\bAIza[A-Za-z0-9_-]{35}\b",
    "jwt": r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    # The whole PEM block, not just the header: the body is the key, and
    # anyone can prepend a standard header to it.
    "private_key": PEM_RE,
}
# kind -> a literal that every match of that kind holds. Without it in the text the regex is not run, so
# dozens of patterns stay cheap on a large payload. A kind with no hint always runs.
HINTS = {}


# More exact provider formats, adapted from secret-box (MIT, github.com/ray-amjad/claude-code-mods,
# plugins/secret-box/hooks/detect.ts). Each is a vendor's own prefix and body shape, so a match means one
# thing and acts everywhere. A prefix counts at the start of a word, or right after a JSON/URL escape that
# ends in a letter or digit (`\n`, `\u0022`, `%3D`): `task-runner-for-the-build` is not a key. Every
# quantifier is bounded, and each kind has a hint, a literal its matches hold, so the regex is skipped when
# the text cannot hold one.
_ESCAPES = r"(?<=\\[nrtfbv])|(?<=\\u[0-9A-Fa-f]{4})|(?<=[%=]3D)"
_TAIL = r"[A-Za-z0-9_-]{0,4096}"  # the rest of the token, so a match that stops at `-` or `_` leaks no tail


def _word(prefix, body, edge="A-Za-z0-9", tail=True):
    """prefix (one fixed-width regex, or a list of them) is written first and the boundary is checked behind
    it, so the regex engine can jump between occurrences of the prefix instead of testing the boundary at
    every character. Python's lookbehind must be fixed width, hence a list for prefixes of unequal length."""
    heads = [prefix] if isinstance(prefix, str) else prefix
    edge_rx = r"(?:(?<![%s])|%s)" % (edge, _ESCAPES)
    branches = ["%s(?<=%s%s)" % (head, edge_rx, head) for head in heads]
    return "%s%s%s" % (branches[0] if len(branches) == 1 else "(?:" + "|".join(branches) + ")", body,
                       _TAIL if tail else "")


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_KEY = "[A-Za-z0-9_-]"
_VENDOR_SHAPES = [  # (kind, hint, regex)
    ("slack_app", "xapp-", _word("xapp-", "[0-9]-[A-Za-z0-9-]{10,4096}")),
    ("stripe_webhook", "whsec_", _word("whsec_", "[A-Za-z0-9]{16,4096}")),
    # Stripe says a client secret must not be logged or shown to anyone but the customer.
    ("stripe_client_secret", "_secret_",
     _word(["pi_", "seti_"], "[A-Za-z0-9]{14,64}_secret_[A-Za-z0-9]{16,4096}", "A-Za-z0-9_")),
    ("google_oauth", "ya29.", _word(r"ya29\.", _KEY + "{20,4096}")),
    ("google_client_secret", "GOCSPX-", _word("GOCSPX-", _KEY + "{20,4096}")),
    ("npm", "npm_", _word("npm_", "[A-Za-z0-9]{30,4096}")),
    ("digitalocean", "dop_v1_", _word("dop_v1_", "[a-f0-9]{40,4096}")),
    ("gitlab", "gl", _word(["glpat-", "glrt-", "gldt-", "glptt-", "glcbt-", "glimt-", "glft-", "glsoat-", "gloas-", "glagent-"],
           _KEY + "{20,4096}")),
    ("shopify", "shpat_", _word("shpat_", "[a-f0-9]{32,4096}")),
    ("sendgrid", "SG.", _word(r"SG\.", _KEY + r"{16,4096}\." + _KEY + "{16,4096}")),
    ("slack_webhook", "hooks.slack.com", r"https://hooks\.slack\.com/services/[A-Za-z0-9/+_-]{16,4096}"),
    ("discord_webhook", "/api/webhooks/",
     r"https://discord(?:app)?\.com/api/webhooks/[0-9]{1,30}/[A-Za-z0-9_-]{16,4096}"),
    ("vercel_blob", "vercel_blob_rw_", _word("vercel_blob_rw_", "[A-Za-z0-9]{16}_[A-Za-z0-9]{30}")),
    ("tailscale", "tskey-", _word("tskey-", "[a-z]{1,20}-" + _KEY + "{20,4096}")),
    ("planetscale", "pscale_", _word("pscale_", "(?:tkn|pw|oauth)_" + _KEY + "{32,4096}")),
    ("paddle", "pdl_", _word("pdl_", "(?:live|sdbx)_apikey_" + _KEY + "{20,4096}")),
    ("pypi", "pypi-AgE", _word("pypi-AgE", _KEY + "{50,4096}")),
    ("sentry", "sntrys_eyJ", _word("sntrys_eyJ", "[A-Za-z0-9+/=_-]{50,4096}")),
    ("pinecone", "pcsk_", _word("pcsk_", _KEY + "{40,4096}")),
    ("heroku", "HRKU-AA", _word("HRKU-AA", _KEY + "{40,4096}")),
    ("docker", "dckr_", _word("dckr_", "(?:pat|oat)_" + _KEY + "{20,4096}")),
    ("figma", "figd_", _word("figd_", _KEY + "{30,4096}")),
    ("browserbase", "bb_live_", _word("bb_live_", _KEY + "{20,4096}")),
    ("supabase", "sb_secret_", _word("sb_secret_", _KEY + "{20,4096}")),
    ("atlassian", "ATATT3", _word("ATATT3", "[A-Za-z0-9_=-]{100,4096}")),
    ("mapbox", "k.eyJ", _word(r"[st]k\.eyJ", _KEY + r"{10,4096}\." + _KEY + "{20,4096}")),
    ("huggingface", "hf_", _word("hf_", "[A-Za-z0-9]{34}(?![A-Za-z0-9_])")),
    ("huggingface_org", "api_org_", _word("api_org_", "[A-Za-z0-9]{34}(?![A-Za-z0-9_])")),
    ("onepassword", "ops_eyJ", _word("ops_eyJ", "[A-Za-z0-9+/=_-]{50,4096}")),
    ("fly", "fm", _word(["fm1_", "fm2_", "fm1r_", "fm2r_", "fm1a_", "fm2a_"], "[A-Za-z0-9+/=,_-]{50,4096}")),
    ("twitter", "AAAAAAAAAAAAAAAAAAAAA", _word("AAAAAAAAAAAAAAAAAAAAA", "[A-Za-z0-9]{0,200}%[A-Za-z0-9%]{30,4096}")),
    ("e2b", "e2b_", _word("e2b_", r"[a-f0-9]{40}(?![\w-])")),
    ("langsmith", "lsv2_", _word("lsv2_", r"(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}(?![\w-])")),
    ("axiom", "xa", _word("xa[ap]t-", _UUID + r"(?![\w-])")),
    ("tavily", "tvly-", _word("tvly-", "(?:dev-|prod-)?[A-Za-z0-9]{32,4096}")),
    ("triggerdev", "tr_", _word("tr_", "(?:dev|prod|stg|pat)_[A-Za-z0-9]{20,4096}", "A-Za-z0-9_")),
    ("telegram", ":AA", r"(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])"),
    ("age_key", "AGE-SECRET-KEY-1", _word("AGE-SECRET-KEY-1", "[0-9A-Z]{58}")),
    ("age_plugin_key", "AGE-PLUGIN-", _word("AGE-PLUGIN-", "[A-Z0-9]{1,40}-1[0-9A-Z]{20,4096}")),
    ("newrelic", "NR", _word("NR(?:AK|II|JS|AA|RA)-", "[A-Za-z0-9_-]{27,40}")),
    ("dynatrace", "dt0c01.", _word(r"dt0c01\.", r"[A-Z0-9]{24}\.[A-Z0-9]{64}")),
    ("hubspot", "pat-", _word("pat-(?:na|eu|ap)[0-9]-", _UUID + r"(?![\w-])")),
    ("linear", "lin_oauth_", _word("lin_oauth_", "[a-f0-9]{64}")),
    ("shippo", "shippo_", _word("shippo_(?:live|test)_", "[a-f0-9]{40}")),
    ("braintree", "access_token$",
     r"access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32}"),
]
for _kind, _hint, _rx in _VENDOR_SHAPES:
    PATTERNS[_kind] = _rx
    HINTS[_kind] = _hint
_COMPILED = {kind: re.compile(rx) for kind, rx in PATTERNS.items()}

# The second tier acts only when output is redacted, never when a prompt or a tool call is judged: a false
# match here hides a word from the agent, but cannot refuse a command. A pattern may name a `secret` group;
# then only that group is replaced (`postgres://app:[redacted:url_password]@db`).
_URL_SCHEME = r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://"
_URL_HOST = r"(?:[A-Za-z0-9._-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::\d{1,5})?"
# What may follow a host: anything but a host character or another `@` (a `@` in the password means this one is
# not the last). A `)`, `,`, `;`, `!` or the end of the text all end it. A required `/` or space left a password
# visible when the URL sat in parentheses or a comma list.
_HOST_END = r"(?![A-Za-z0-9._@%-])"
_B64 = r"[A-Za-z0-9+/]{8,}={0,2}"
# Every pattern stays on one line (a space or tab, never `\s`, between a name and its value):
# the run filter releases whole lines, and a pattern that spanned two could match a token still arriving.
OUTPUT_PATTERNS = {
    # Named credentials: the name or the position says it is one, so no entropy test is needed.
    # postgres://user:PASSWORD@host. The user may be empty (redis://:pw@host), the password may hold `/` or
    # `@`: it ends at the `@` that is followed by a host. A port (`host:8080/`) is not a password.
    "url_password": _URL_SCHEME + r"[^\s/@:\[\]]{0,200}:(?!\d{1,5}(?:[/?#]|$))"
                    r"(?P<secret>[^\s\"'`<>]{3,200})@(?=" + _URL_HOST + _HOST_END + ")",
    # A token alone as the user part: https://<token>@dev.azure.com/... (needs a letter and a digit).
    "url_token": _URL_SCHEME + r"(?=[A-Za-z_-]{0,200}[0-9])(?=[0-9_-]{0,200}[A-Za-z])"
                 r"(?P<secret>[A-Za-z0-9_-]{20,})@(?=" + _URL_HOST + _HOST_END + ")",
    # ?api_key=, &token=, ;sig= ... with a value of 16+ characters holding a letter and a digit. The value runs to
    # the next delimiter (& # ; a space, a quote, < > ) ]), so a tail after `:` or `!` is masked with it.
    "url_param": r"[?&;](?:[A-Za-z0-9._-]{0,60}[_.-])?"
                 r"(?i:api[_-]?key|apikey|key|token|secret|sig|signature|password|passwd|pwd|auth|credential)="
                 r"(?=[^\s\"'&#;<>)\]]{0,400}[0-9])(?=[^\s\"'&#;<>)\]]{0,400}[A-Za-z])"
                 r"(?P<secret>[^\s\"'&#;<>)\]]{16,})",
    # --password x, --api-key=x, --token 'x'. Not --password-file or --password-stdin.
    "cli_password": r"(?<!\S)--?(?:password|passwd|pass|api-key|apikey|api_key|token|client-secret|auth-token"
                    r"|access-token)(?:=|[ \t]+)(?P<q>[\"']?)(?P<secret>[^\s\"'=-][^\s\"']{2,})(?P=q)",
    "cli_userpass": r"\b(?:curl|wget|http|https|xh|httpie|lftp|ftp)\b[^\n|;&]{0,300}?[ \t]"
                    r"(?:-u|-U|--user|--proxy-user)(?:[ \t]+|=)[\"']?[^\s:\"']{1,200}:(?P<secret>[^\s\"'`]{3,})",
    "mysql_password": r"\b(?:mysql(?:dump|admin|import|sh|check|slap|binlog)?|mariadb(?:-dump|-admin)?)\b"
                      r"[^\n|;&]{0,300}?[ \t]-p(?P<secret>[^\s`-][^\s`]{2,})",
    # DB_PASSWORD=x, PGPASSWORD=x, ?password=x, &pwd=x
    "password_assignment": r"(?i:(?<![^\s;&?,])-{0,2}(?:[a-z0-9._-]{0,60}[_.-]|pg)?(?:password|passwd)=)"
                           r"(?P<secret>[^\s\"'&;,]{3,})",
    # The quoted form of the same: DB_PASSWORD="x y", PGPASSWORD='x'. The value may hold spaces, `;&,` and the other
    # quote character. A double-quoted value takes a backslash escape as a unit (`\\"` does not end it); a
    # single-quoted one has no escapes (a shell reads `'ab\\'` as ending at the second quote). Each is bounded at 200
    # units so a line of unclosed quotes cannot make the scan quadratic.
    "password_quoted": r"(?i:(?<![^\s;&?,])-{0,2}(?:[a-z0-9._-]{0,60}[_.-]|pg)?(?:password|passwd)=)"
                       r"\"(?P<secret>(?:\\.|[^\n\"\\]){3,200})\"",
    "password_squoted": r"(?i:(?<![^\s;&?,])-{0,2}(?:[a-z0-9._-]{0,60}[_.-]|pg)?(?:password|passwd)=)"
                        r"'(?P<secret>[^\n']{3,200})'",
    "pwd_param": r"[;&?](?i:pwd)=(?P<secret>[^\s\"'&;,]{3,})",
    "auth_bearer": r"\b[Bb]earer[ \t]+(?=[A-Za-z0-9._~+/=-]{0,500}[0-9])(?=[A-Za-z0-9._~+/=-]{0,500}[A-Za-z])"
                   r"(?P<secret>[A-Za-z0-9._~+/=-]{16,})",
    "auth_basic": r"(?i:authorization)[\"']?[ \t]*[:=][ \t]*[\"']?[Bb]asic[ \t]+(?P<secret>" + _B64
                  + r")(?![A-Za-z0-9+/=])",
    # A header held under its own key in a structured result (`{"Authorization": "Basic ..."}`): the value
    # starts its string, so the name is not beside it. Needs a digit, `+`, `/` or `=` ("Basic Authentication" is prose).
    "auth_basic_value": r"(?m:^)[ \t]*[Bb]asic[ \t]+(?=[A-Za-z0-9+/]{0,200}[0-9+/=])(?P<secret>" + _B64
                        + r")(?![A-Za-z0-9+/=])",
    "docker_auth": r"[\"']auth[\"'][ \t]*:[ \t]*[\"'](?P<secret>" + _B64 + r")[\"']",
    # Vendor shapes too weak to refuse a command on (a bare hex run, a short prefix): masked in output only.
    # Stripe's documentation quotes test keys, so one in a prompt or command is not refused; it is masked in output.
    "stripe_test": r"\b[rs]k_test_[A-Za-z0-9]{20,}",
    "twilio_sk": _word("SK", r"[0-9a-f]{32}(?![\w-])", tail=False),
    "twilio_auth": r"AC(?<=(?<![A-Za-z0-9])AC)[0-9a-f]{32}[\"']?[ \t]*[,:][ \t]*[\"']?"
                   r"(?P<secret>[0-9a-f]{32})(?![0-9A-Za-z])",
    "klaviyo": _word("pk_", r"[A-Za-z0-9]{34}(?![A-Za-z0-9_])", "A-Za-z0-9_", tail=False),
    "resend": _word("re_", r"[A-Za-z0-9]{8}_[A-Za-z0-9]{24}(?![A-Za-z0-9_])", "A-Za-z0-9_", tail=False),
    "airtable": _word("pat", r"[A-Za-z0-9]{14}\.[a-f0-9]{64}", tail=False),
    "databricks": _word("dapi", r"[a-f0-9]{32}(?:-[0-9]{1,2})?(?![\w-])", tail=False),
    "mailchimp": r"(?<![A-Za-z0-9])[a-f0-9]{32}-us[0-9]{1,2}(?![\w-])",
    "deepl": r"(?<![0-9a-f-])" + _UUID + r":fx(?!\w)",
    "azure_client_secret": r"[A-Za-z0-9_~.-]{3}[0-9][A-Za-z0-9_~.-]?Q~[A-Za-z0-9_~.-]{31,}",
    "asana": r"(?<![0-9])[0-9]/[0-9]{8,30}(?:/[0-9]{8,30})?:[0-9a-f]{32}",
    "launchdarkly_sdk": _word("sdk-", _UUID + r"(?![\w-])", tail=False),
}
HINTS.update({"password_assignment": "pass", "password_quoted": "pass", "password_squoted": "pass", "pwd_param": "pwd=", "auth_basic": "authorization", "cli_userpass": "-u",
              "url_password": "://", "url_token": "://", "url_param": "=", "auth_bearer": "earer",
              "docker_auth": "auth", "stripe_test": "k_test_", "auth_basic_value": "asic", "twilio_sk": "SK", "twilio_auth": "AC", "klaviyo": "pk_", "resend": "re_",
              "airtable": "pat", "databricks": "dapi", "mailchimp": "-us", "deepl": ":fx",
              "azure_client_secret": "Q~", "asana": ":", "launchdarkly_sdk": "sdk-"})
_COMPILED_OUTPUT = {kind: re.compile(rx) for kind, rx in OUTPUT_PATTERNS.items()}

# Kinds whose regex ignores case: their hint is lower case and is looked for in the lower-cased text.
_CASE_BLIND = {"password_assignment", "password_quoted", "password_squoted", "pwd_param", "auth_basic", "cli_userpass"}


def _hinted(kind, text, cache):
    """Whether text can hold a match of kind. `cache` is a dict kept for one scan: the lower-cased copy of a
    text is made once for all the case-blind kinds, and again only when masking has changed the text."""
    hint = HINTS.get(kind)
    if hint is None:
        return True
    if kind not in _CASE_BLIND:
        return hint in text
    if cache.get("text") is not text:
        cache["text"], cache["lower"] = text, text.lower()
    return hint in cache["lower"]


# Values that stand in for a secret without being one. Whole-value shapes only: a real password may start with
# `$`, `%`, `*` or `<` or be written in capitals, so the first character alone decides nothing. A command
# substitution is not here: the check cannot see quoting, and `'$(x)'` is a literal value.
_STAND_IN = re.compile(
    r"\$(?:[A-Z][A-Z0-9_]*|[a-z][a-z_]*)\Z"  # $DB_PASS, $db_pass: not mixed case, not letters with digits
    r"|\$\{[^{}]{1,100}\}\Z"  # ${VAR:-default}
    r"|<[^<>\s]{1,60}>\Z"  # <password>
    r"|\{\{[^{}]{1,100}\}\}\Z"  # {{ template }}
    r"|%\([A-Za-z_][A-Za-z0-9_]*\)s\Z"  # %(name)s
    r"|\*{3,}\Z|\.{3}\Z|\u2026\Z"  # ***, ..., the ellipsis character
    r"|(?i:x{3,}|password|passwd|pass|pw|pwd|secret|changeme)\Z"
    r"|\[(?:securikey|redacted):[^\]\s]{1,100}\]\Z")  # a tag from an earlier pass


def _is_stand_in(value):
    return bool(_STAND_IN.match(value))


def _mask(kind, rx, text):
    """(text with the matches replaced, how many were). A stand-in value is left alone and not counted."""
    tag = "[redacted:%s]" % kind
    grouped = "secret" in rx.groupindex
    hits = 0

    def replace(match):
        nonlocal hits
        if not grouped:
            hits += 1
            return tag
        value = match.group("secret")
        if value is None or _is_stand_in(value):
            return match.group(0)
        hits += 1
        whole, start = match.group(0), match.start()
        return whole[:match.start("secret") - start] + tag + whole[match.end("secret") - start:]

    return rx.sub(replace, text), hits


def _variants(value):
    if not isinstance(value, str):
        # A stored value that is not a string cannot be matched, and must not
        # raise: a corrupt map must not take the hook down.
        return []
    forms = {value, base64.b64encode(value.encode()).decode(), urllib.parse.quote(value, safe="")}
    return [f for f in forms if len(f) >= MIN_SECRET_LEN]


# The characters that are rare in ordinary text, rarest first. A form's signature is the
# rarest character it holds, so a text without that character cannot hold the form.
_RARITY = "~^`\\|&{}[]<>$%*#@!?+=:;/,-_."


def _signature(form):
    """The character a text must hold for the form to be in it.

    A form that is a substring of a text has all of its characters in that text, so this
    never rules out a real hit: it only lets most texts be ruled out with one lookup.
    """
    for char in _RARITY:
        if char in form:
            return char
    for char in form:
        if char.isdigit():
            return char
    for char in form:
        if char.isupper():
            return char
    return form[0]


class KnownForms(list):
    """[(form, name)] for every stored secret, longest first, with the signature of each form.

    A list of pairs, so it is used like the list of pairs it was before. The signatures are
    what makes a hook call cheap: a form can only be in a text that holds its signature
    character, so the forms that can't be in the payload are dropped once, and the rest are
    the only ones searched for.
    """

    def __init__(self, pairs):
        super().__init__((form, name) for form, name, _ in pairs)
        self.signatures = {form: signature for form, _, signature in pairs}

    def in_text(self, text):
        """The pairs whose form can be in text: the ones whose signature character is in it.

        A form that is in the text has all of its characters there, so this never drops a
        form that could match. The text is scanned once per signature character, not once
        per form.
        """
        if not self:
            return []
        present = {signature for signature in self.signatures.values() if signature in text}
        return [pair for pair in self if self.signatures[pair[0]] in present]


def known_forms(secrets):
    """The forms of every stored secret, longest first.

    A secret that contains another is replaced whole, so the longest form has
    to come first. Build this once per hook invocation: rebuilding it for
    every string in a tool input or output is what made the hooks slow on a
    large payload.
    """
    pairs = [(form, name, _signature(form)) for name, value in secrets.items()
             if isinstance(value, str) and len(value) >= MIN_SECRET_LEN
             for form in _variants(value)]
    return KnownForms(sorted(pairs, key=lambda p: -len(p[0])))


NO_KNOWN = known_forms({})  # nothing is stored, so there is nothing to match


def find(text, secrets=None, known=None):
    """Sorted labels of everything secret in text: stored secret names and pattern kinds.

    known: the pairs from known_forms(), when the caller already has them.
    """
    pairs = known if known is not None else known_forms(secrets or {})
    labels = {name for form, name in pairs if form in text}
    cache = {}
    labels |= {kind for kind, rx in _COMPILED.items() if _hinted(kind, text, cache) and rx.search(text)}
    return sorted(labels)


def redact(text, secrets=None, known=None, patterns=True):
    """(redacted text, labels). Stored values become [securikey:NAME]; pattern hits [redacted:KIND].
    patterns=False replaces stored values only (for text that may still be growing at its end: a pattern of
    unbounded length would match a partial token and let the rest of it through)."""
    pairs = known if known is not None else known_forms(secrets or {})
    labels = set()
    for form, name in pairs:
        if form in text:
            text = text.replace(form, "[securikey:%s]" % name)
            labels.add(name)
    cache = {}
    for kind, rx in (_COMPILED.items() if patterns else ()):
        if _hinted(kind, text, cache):
            text, n = rx.subn("[redacted:%s]" % kind, text)
            if n:
                labels.add(kind)
    for kind, rx in (_COMPILED_OUTPUT.items() if patterns else ()):
        if _hinted(kind, text, cache):
            text, n = _mask(kind, rx, text)
            if n:
                labels.add(kind)
    return text, sorted(labels)


def redact_obj(obj, secrets=None, known=None):
    """Redact every string inside a JSON-like value, keeping its shape. Returns (value, labels)."""
    if isinstance(obj, str):
        return redact(obj, secrets, known)
    labels = set()
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            # A key can carry a secret too: a parsed dotenv or an MCP map is
            # keyed by content.
            new_key, found = redact(k, secrets, known)
            labels.update(found)
            # Two keys that redact to the same marker must not collide, or one
            # value would be dropped from the response.
            if new_key in out:
                suffix = 2
                while "%s#%d" % (new_key, suffix) in out:
                    suffix += 1
                new_key = "%s#%d" % (new_key, suffix)
            out[new_key], found = redact_obj(v, secrets, known)
            labels.update(found)
        return out, sorted(labels)
    if isinstance(obj, list):
        out = []
        for v in obj:
            item, found = redact_obj(v, secrets, known)
            labels.update(found)
            out.append(item)
        return out, sorted(labels)
    return obj, []
