import pytest

from redactor.rules import find_spans, iban_ok, looks_random, luhn_ok


def labels(text, **kw):
    return [(s.label, text[s.start:s.end]) for s in find_spans(text, **kw)]


AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
AI_KEY = "sk-" + "proj-" + "9fQ2xLr7TbWm4KpZ8vNs3HcYd1"
DASHES = "-" * 5
PEM_BLOCK = f"{DASHES}BEGIN RSA PRIVATE KEY{DASHES}\nMIIEpAIBAAKCAQEA\n{DASHES}END RSA PRIVATE KEY{DASHES}"
GITHUB_TOKEN = "gh" + "p_" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"
VENDOR_TOKENS = {
    "gitlab": "gl" + "pat-" + "A1b2C3d4E5",
    "npm": "np" + "m_" + "A" * 20,
    "pypi": "py" + "pi-" + "A" * 20,
    "sendgrid": "S" + "G." + "A" * 16 + "." + "B" * 16,
    "basic": "Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
    "slack": "https://hooks.slack.com/services/" + "T" + "A" * 8 + "/" + "B" + "C" * 8 + "/" + "D" * 24,
}


@pytest.mark.parametrize("text,label,value", [
    ("contact me at jane.doe+work@example.co.uk today", "EMAIL", "jane.doe+work@example.co.uk"),
    ("Phone: (415) 555-0132", "PHONE", "(415) 555-0132"),
    ("call +44 20 7946 0958 now", "PHONE", "+44 20 7946 0958"),
    ("Card 4111 1111 1111 1111 exp 12/29", "CREDIT_CARD", "4111 1111 1111 1111"),
    ("SSN: 219-09-9999", "US_SSN", "219-09-9999"),
    ("IBAN GB82 WEST 1234 5698 7654 32", "IBAN", "GB82 WEST 1234 5698 7654 32"),
    ("host 10.0.12.254 is down", "IP_ADDRESS", "10.0.12.254"),
    ("addr 2001:db8::8a2e:370:7334", "IP_ADDRESS", "2001:db8::8a2e:370:7334"),
    ("mac 00:1A:2B:3C:4D:5E", "MAC_ADDRESS", "00:1A:2B:3C:4D:5E"),
    (f"key {AWS_KEY} here", "AWS_ACCESS_KEY", AWS_KEY),
    (f"token {GITHUB_TOKEN}", "GITHUB_TOKEN", GITHUB_TOKEN),
    (f"OPENAI_API_KEY={AI_KEY}", "AI_API_KEY", AI_KEY),
    ("HF_TOKEN=hf_AbCdEfGhIjKlMnOpQrStUvWxYz01234567", "HUGGINGFACE_TOKEN",
     "hf_AbCdEfGhIjKlMnOpQrStUvWxYz01234567"),
    ("Authorization: Bearer abcDEF123456ghiJKL789", "BEARER_TOKEN", "abcDEF123456ghiJKL789"),
    ("password: hunter2!", "PASSWORD_OR_SECRET", "hunter2!"),
    ("https://x.io/cb?code=Zx81kLpQ02mN&state=1", "URL_TOKEN", "Zx81kLpQ02mN"),
    (PEM_BLOCK, "PRIVATE_KEY", PEM_BLOCK),
    ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N", "JWT",
     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"),
    ("DOB: 04/12/1987", "DATE_OF_BIRTH", "04/12/1987"),
    ("Passport No: X1234567", "PASSPORT", "X1234567"),
    ("wallet 0x52908400098527886E0F7030069857D2E4169EE7", "CRYPTO_WALLET",
     "0x52908400098527886E0F7030069857D2E4169EE7"),
    ("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI7K7MDENGbPxRfiCYz3kL9mQ", "PASSWORD_OR_SECRET",
     "wJalrXUtnFEMI7K7MDENGbPxRfiCYz3kL9mQ"),
    ('"client_secret": "a1b2c3d4e5"', "PASSWORD_OR_SECRET", "a1b2c3d4e5"),
    ("DB_PASSWORD=Pr0dP4ss!2026", "PASSWORD_OR_SECRET", "Pr0dP4ss!2026"),
    ("postgres://admin:Pr0dP4ss!2026@10.20.30.40:5432/db", "URL_PASSWORD", "Pr0dP4ss!2026"),
    ("STRIPE_SECRET_KEY=sk_1ive_51HxQ2eKz8LmN4pRtY7uVwXa9", "STRIPE_KEY", "sk_1ive_51HxQ2eKz8LmN4pRtY7uVwXa9"),
    (f"token {VENDOR_TOKENS['gitlab']}", "GITLAB_TOKEN", VENDOR_TOKENS["gitlab"]),
    (f"token {VENDOR_TOKENS['npm']}", "NPM_TOKEN", VENDOR_TOKENS["npm"]),
    (f"token {VENDOR_TOKENS['pypi']}", "PYPI_TOKEN", VENDOR_TOKENS["pypi"]),
    (f"token {VENDOR_TOKENS['sendgrid']}", "SENDGRID_API_KEY", VENDOR_TOKENS["sendgrid"]),
    (VENDOR_TOKENS["basic"], "BASIC_AUTH", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
    (VENDOR_TOKENS["slack"], "SLACK_WEBHOOK", VENDOR_TOKENS["slack"]),
])
def test_detects(text, label, value):
    assert (label, value) in labels(text)


@pytest.mark.parametrize("text", [
    "Theme: Light    Language: English    Notifications: On",
    "Order #123456 shipped on 2026-09-24",
    "Card 4111 1111 1111 1112",           # fails Luhn
    "SSN: 000-12-3456",                   # invalid area number
    "password: ********",                 # already masked
    "Version 12:30:45 build",
    "useSomeVeryLongCamelCaseIdentifierName",
    "The secretary: Dana will join",       # 'secret' prefix of another word
    "TOKEN_URL=https://login.example.com/oauth2/token",
    "password: required",
])
def test_no_false_positives(text):
    assert labels(text) == []


def test_category_filter():
    text = f"mail a@b.com key {AWS_KEY}"
    assert [l for l, _ in labels(text, categories=["secrets"])] == ["AWS_ACCESS_KEY"]
    assert [l for l, _ in labels(text, categories=["contact"])] == ["EMAIL"]


def test_custom_terms_case_insensitive():
    assert labels("Project FALCON launch", custom_terms=["project falcon"]) == [("CUSTOM", "Project FALCON")]


def test_overlaps_resolved():
    spans = find_spans(f"OPENAI_API_KEY={AI_KEY}")
    assert len(spans) == 1


def test_phone_match_stops_before_ocr_newline_spillover():
    assert ("PHONE", "+1 (415) 555-0132") in labels("Call +1 (415) 555-0132\n14 now")


def test_validators():
    assert luhn_ok("4111111111111111") and not luhn_ok("4111111111111112")
    assert iban_ok("DE89 3704 0044 0532 0130 00") and not iban_ok("DE89 3704 0044 0532 0130 01")
    assert looks_random("x9Kq2LmZ7vB4nR8tW1yP3sD6") and not looks_random("aaaaaaaaaaaaaaaaaaaaaaaa")


# ---- regressions from a real chat screenshot (Teams): passwords with spaces, chat headers ----

@pytest.mark.parametrize("text,value", [
    ("password: hK3#9vLp jfn2n2mcnkc2", "hK3#9vLp jfn2n2mcnkc2"),
    ("password: mypass jfn2n2mcnkc2", "mypass jfn2n2mcnkc2"),
    ("Password = Summer2026!xQ7jfn2n2mcnkc2", "Summer2026!xQ7jfn2n2mcnkc2"),
    ("password: hunter2 please", "hunter2"),
    ("pwd: Tr0ub4dor&3 Thanks", "Tr0ub4dor&3"),
])
def test_secret_value_covers_whole_value(text, value):
    s = next(x for x in find_spans(text) if x.label == "PASSWORD_OR_SECRET")
    assert text[s.start:s.end] == value


@pytest.mark.parametrize("text,name", [
    ("Parag Sawant Yesterday 12:02 PM", "Parag Sawant"),
    ("Parag Sawant 11:20 AM", "Parag Sawant"),
    ("Nikhil KulkarniYesterday 12:02 PM", "Nikhil Kulkarni"),  # OCR dropped the space
    ("Olumide Adeyemi (External) Mon 9:05", "Olumide Adeyemi"),
    ("Maria de la Cruz Sep 24, 2026, 3:41 PM", "Maria de la Cruz"),
    ("thanks @Wei Zhang for the fix", "Wei Zhang"),
    ("Hi Aarav, can you check this?", "Aarav"),
    ("From: Siddharth Rao", "Siddharth Rao"),
])
def test_person_rules(text, name):
    assert name in [text[s.start:s.end] for s in find_spans(text, ["person"])]


@pytest.mark.parametrize("text", ["Daily Standup 9:30 AM", "Updated 3:45 PM", "Yesterday 12:15 PM", "Last read",
                                  "Hi Team, quick update", "Sprint Planning Mon 10:00", "Shift+Enter starts a new line."])
def test_no_person_false_positive(text):
    assert find_spans(text, ["person"]) == []


# ---- fork: whole labelled-secret values (punctuation inside), OCR misreads, path names ----
def _redacted(text, **kw):
    """`text` with every span replaced by `#`, so overlapping spans are easy to assert on."""
    chars = list(text)
    for s in find_spans(text, **kw):
        chars[s.start:s.end] = "#" * (s.end - s.start)
    return "".join(chars)


@pytest.mark.parametrize("text,expected", [
    ('"password": "abc;rastnn128"', '"password": "#############"'),
    ('"password": "ab;cdefgh",', '"password": "#########",'),
    ('"password": "a,b\'c\\"d e f!@#$%^&*()"', '"password": "' + "#" * 22 + '"'),
    ('"password": "x"y;z", "user": "bob"', '"password": "#####", "user": "bob"'),
    ("password = 'p@ss;w,rd'  # comment", "password = '#########'  # comment"),
    ("Password: kd;9Fz,Qw", "Password: #########"),
    ("Server=db;User Id=sa;Password=Pw;7x,Kq2;Database=prod;",
     "Server=db;User Id=sa;Password=#########;Database=prod;"),
    ("API_KEY=Zt|8<k>{q}[w]~e", "API_KEY=###############"),
    ('"token": "a b;c d,e f"', '"token": "###########"'),
    ('"secret": ";;start;with;semis"', '"secret": "##################"'),
    ('"password": “abc;def”', '"password": ' + "#" * 8 + "”"),
    # OCR misreads: `:` as `;`, `password` as `pessword`, closing quote as `*` / `™`
    ("Password; kd;9Fz,Qw", "Password; #########"),
    ('“pessword": “abc;def12"', '“pessword": “#########"'),
    ('“token*: “a bi¢ d.e f*', '“token*: “' + "#" * 12),
    ('"secret™: “;;startiwithisemis"', '"secret™: “##################"'),
])
def test_labelled_secret_whole_value(text, expected):
    assert _redacted(text, categories=["secrets"]) == expected


@pytest.mark.parametrize("text", [
    "Enter your password; then sign in",
    "Forgot password; reset it",
    "Enter your password, then continue",
    "compass: north",
    "password: null",
])
def test_labelled_secret_no_false_positives(text):
    assert _redacted(text, categories=["secrets"]) == text


@pytest.mark.parametrize("text,name", [
    (".../slayers/Summers, Buffy/1999/Performance Review.xlsx", "Summers, Buffy"),
    ("Home > Rosenberg, willow > Notes", "Rosenberg, willow"),
    ("Giles, Rupert E. | Library", "Giles, Rupert E."),
])
def test_path_surname_first(text, name):
    assert ("PERSON", name) in labels(text)


@pytest.mark.parametrize("text,segment", [
    # Several people in one folder; the last name was left visible when NER missed it.
    ("Summers, Buffy, Giles, Rupert & ROSENBERG, Willow/", "Summers, Buffy, Giles, Rupert & ROSENBERG, Willow"),
    ("/Harris, Xander and Chase, Cordelia/", "Harris, Xander and Chase, Cordelia"),
    ("/Osbourne, Daniel; Maclay, Tara/2003", "Osbourne, Daniel; Maclay, Tara"),
    # OCR joins a report table's columns into one row, so the path follows other text.
    ("12/14/2026 6:53:44 AM Folder Summers, Buffy & ROSENBERG, Willow/ The default storage account",
     "Summers, Buffy & ROSENBERG, Willow"),
    ("6:53:44 AM Folder Giles, Rupert/ The default storage account", "Giles, Rupert"),
    # "SURNAME Firstname Middle": NER trims lowercase given names and can miss a caps surname.
    ("ROSENBERG Willow Danielle; MACLAY Tara jane/", "ROSENBERG Willow Danielle; MACLAY Tara jane"),
    ("SUMMERS Joyce-Ann Marie and SUMMERS Buffy Anne dawn/ The default storage account",
     "SUMMERS Joyce-Ann Marie and SUMMERS Buffy Anne dawn"),
    ("/HARRIS Alexander/", "HARRIS Alexander"),
    ("WYNDAM-PRYCE, Wesley Wilfred Ignatius/", "WYNDAM-PRYCE, Wesley Wilfred Ignatius"),
])
def test_path_surname_first_lists(text, segment):
    assert ("PERSON", segment) in labels(text)


def test_path_surname_first_needs_separator():
    assert not [s for s in find_spans("File, Edit, View") if s.label == "PERSON"]
    assert not [s for s in find_spans("Folder Summers, Buffy & Rosenberg, Willow") if s.label == "PERSON"]
    assert not [s for s in find_spans("NEW Copy completed") if s.label == "PERSON"]
