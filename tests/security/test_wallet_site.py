"""Batch W2 (round 06): the Wallet's site rule for address-bar text (design sections 3.1 and 3.2).

A fill goes only to a page whose host, read from the browser's own address bar, equals a host the
item is bound to. These tests fix that rule with a table: lookalikes, http, userinfo, ports, IP
literals, IDN and punycode, trailing dots, www, case, and path, query and fragment ignored. They
use no desktop and no network. Text with hidden or non-ASCII characters is written with \\N names
so that this file itself stays plain ASCII.
"""

from __future__ import annotations

import pytest

from bot_shell import wallet_site
from bot_shell.wallet import WalletError, host_of

CANARY = "Canary-Passw0rd-7Qz"

ACCEPTED = [
    # The bar's text, however the browser shows it, names the same host.
    ("github.com", "github.com"),
    ("https://github.com", "github.com"),
    ("HTTPS://GitHub.COM", "github.com"),
    ("https://github.com/", "github.com"),
    ("github.com/login?next=/home#top", "github.com"),
    # Path, query and fragment are ignored; an "@" or a second scheme after the host is not userinfo.
    ("https://github.com/@evil.net/", "github.com"),
    ("https://github.com?next=@evil.net", "github.com"),
    ("https://github.com#@evil.net", "github.com"),
    ("github.com/redirect?to=https://evil.net", "github.com"),
    # A trailing dot is the same host; one only.
    ("https://github.com.", "github.com"),
    ("github.com./login", "github.com"),
    # www. is the same host as the bare name.
    ("https://www.github.com/", "github.com"),
    ("www.github.com", "github.com"),
    # The default port is no port at all.
    ("https://github.com:443/", "github.com"),
    ("github.com:443", "github.com"),
    # A subdomain is its own host. Subdomain binding is not in this rule (no public suffix data).
    ("https://gist.github.com/", "gist.github.com"),
    # Internationalised names are compared in their ASCII form, as the browser resolves them.
    ("https://b\N{LATIN SMALL LETTER U WITH DIAERESIS}cher.de/", "xn--bcher-kva.de"),
    ("https://xn--bcher-kva.de/", "xn--bcher-kva.de"),
    # Fullwidth letters and dots are the same host to a browser, so they are the same here.
    (
        "https://\N{FULLWIDTH LATIN SMALL LETTER G}\N{FULLWIDTH LATIN SMALL LETTER I}"
        "\N{FULLWIDTH LATIN SMALL LETTER T}\N{FULLWIDTH LATIN SMALL LETTER H}"
        "\N{FULLWIDTH LATIN SMALL LETTER U}\N{FULLWIDTH LATIN SMALL LETTER B}"
        "\N{FULLWIDTH FULL STOP}\N{FULLWIDTH LATIN SMALL LETTER C}"
        "\N{FULLWIDTH LATIN SMALL LETTER O}\N{FULLWIDTH LATIN SMALL LETTER M}/",
        "github.com",
    ),
    # A host of exactly the maximum length the bar text allows.
    (
        "https://github.com/" + "a" * (wallet_site.MAX_BAR - len("https://github.com/")),
        "github.com",
    ),
]

# Every one of these is refused. The message never repeats the text (see the canary test below).
REFUSED = [
    # Not https: nothing secret goes over http or to another scheme.
    "http://github.com",
    "HTTP://github.com/",
    "ftp://github.com",
    "chrome://settings",
    "edge://settings",
    "about:blank",
    "file:///C:/Users/someone/secret.txt",
    "javascript:alert(1)",
    "mailto:someone@github.com",
    "view-source:https://github.com",
    "data:text/html,hello",
    "https:github.com",
    "https:/github.com",
    # Userinfo: the host after an "@" is not the page's host, whatever the text looks like.
    "https://user@github.com",
    "https://github.com@evil.net",
    "https://user:pass@github.com",
    "user@github.com",
    "https://github.com%40evil.net",
    "https://github.com%2F@evil.net",
    "https://evil.net\\@github.com",
    # Ports other than the default 443.
    "https://github.com:444",
    "https://github.com:8443",
    "github.com:80",
    "github.com:0443",
    "https://github.com:",
    "https://github.com:443:443",
    # IP literals, v4 and v6, in every spelling a browser accepts.
    "127.0.0.1",
    "https://127.0.0.1/",
    "https://10.0.0.1:443",
    "[::1]",
    "::1",
    "https://[::1]/",
    "https://[2001:db8::1]:443/",
    "https://0x7f000001/",
    "https://127.1/",
    "https://2130706433/",
    # Names that are not public sites.
    "localhost",
    "https://localhost/",
    "https://app.localhost/",
    "https://printer.local/",
    "https://api.internal/",
    "https://x.test/",
    "https://x.onion/",
    # Lookalikes and malformed hosts: a single label, a one-letter TLD, a wildcard, spaces.
    "github",
    "https://github/",
    "github.c",
    "github .com",
    "https://gith ub.com",
    "*.github.com",
    "https://github.com..",
    "github.com..:443",
    # Hidden, control and bidirectional characters, and backslashes, in the bar text.
    "https://git\N{ZERO WIDTH SPACE}hub.com",
    "https://github.com\N{RIGHT-TO-LEFT OVERRIDE}",
    "https://github.com/\N{LEFT-TO-RIGHT ISOLATE}x",
    "github.com\n",
    "github\tcom",
    "github.com\x00",
    "https://github.com\\x",
    "https:\\\\github.com",
    "https://github.com\N{NO-BREAK SPACE}",
    # Empty or nearly empty.
    "",
    " ",
    "https://",
    "https:///",
    "/",
    "?x=1",
    "#top",
    "https://:443/",
    # Too long to be a bar that shows a site.
    "https://github.com/" + "a" * (wallet_site.MAX_BAR - len("https://github.com/") + 1),
]

LOOKALIKES = [
    "paypa1.com",
    "paypal.com.evil.net",
    "paypal-com.net",
    "paypal.co",
    "ypaypal.com",
    "paypal.com.co",
    "xpaypal.com",
    # Mixed script: Cyrillic er and a, Latin rest. Compared as its ASCII form, which is not paypal.com.
    "\N{CYRILLIC SMALL LETTER ER}ayp\N{CYRILLIC SMALL LETTER A}l.com",
    # German sharp s: a different host in a browser (xn--...), not the Latin name without it.
    "fa\N{LATIN SMALL LETTER SHARP S}book.com",
]


@pytest.mark.parametrize(("bar", "host"), ACCEPTED)
def test_the_bar_text_names_the_host_the_browser_would_open(bar, host):
    assert wallet_site.page_host(bar) == host


@pytest.mark.parametrize("bar", REFUSED)
def test_text_that_is_not_a_plain_https_host_is_refused(bar):
    with pytest.raises(WalletError):
        wallet_site.page_host(bar)


@pytest.mark.parametrize("value", [None, 5, b"github.com", ["github.com"], {"host": "github.com"}])
def test_a_bar_value_that_is_not_text_is_refused(value):
    with pytest.raises(WalletError):
        wallet_site.page_host(value)


def test_the_length_limit_is_the_bar_read_limit_and_it_is_exact():
    assert wallet_site.MAX_BAR == 2048
    assert wallet_site.page_host("github.com/" + "a" * 2037) == "github.com"
    with pytest.raises(WalletError):
        wallet_site.page_host("github.com/" + "a" * 2038)


@pytest.mark.parametrize("bar", LOOKALIKES)
def test_a_lookalike_never_matches_the_bound_host(bar):
    assert not wallet_site.bound_to(
        wallet_site.page_host(bar + "/"), ["paypal.com", "fassbook.com"]
    )


def test_mixed_script_and_sharp_s_hosts_have_their_own_ascii_forms():
    assert (
        wallet_site.page_host("https://\N{CYRILLIC SMALL LETTER A}pple.com/") == "xn--pple-43d.com"
    )
    assert wallet_site.page_host("https://fa\N{LATIN SMALL LETTER SHARP S}book.com/") == (
        "xn--fabook-cta.com"
    )
    assert wallet_site.page_host("fa\N{LATIN SMALL LETTER SHARP S}book.com") != "fassbook.com"


def test_storing_a_host_follows_the_same_rule_as_a_bar_read():
    # host_of is the one rule: an item's bound host and a page's host are compared in its output.
    assert host_of("fa\N{LATIN SMALL LETTER SHARP S}book.com") == "xn--fabook-cta.com"
    assert host_of("GitHub.com.") == "github.com"
    with pytest.raises(WalletError):
        host_of("github.com..")


@pytest.mark.parametrize(
    ("host", "sites", "expected"),
    [
        ("github.com", ["github.com"], True),
        ("github.com", ["gist.github.com", "github.com"], True),
        ("gist.github.com", ["github.com"], False),  # No subdomain binding.
        ("github.com.evil.net", ["github.com"], False),
        ("github-com.net", ["github.com"], False),
        ("github.co", ["github.com"], False),
        ("github.com", [], False),
        ("GitHub.com", ["github.com"], True),
        ("github.com.", ["github.com"], True),
        ("", ["github.com"], False),
        ("not a host", ["github.com"], False),
    ],
)
def test_a_page_host_is_bound_only_by_an_exact_bound_host(host, sites, expected):
    assert wallet_site.bound_to(host, sites) is expected


def test_bound_here_reads_the_bar_and_answers_no_for_anything_refused():
    assert wallet_site.bound_here("https://www.github.com/login", ["github.com"]) is True
    assert wallet_site.bound_here("http://github.com", ["github.com"]) is False
    assert wallet_site.bound_here("https://github.com.evil.net/", ["github.com"]) is False
    assert wallet_site.bound_here("", ["github.com"]) is False


def test_a_refusal_never_repeats_the_bar_text():
    texts = [
        "https://user:" + CANARY + "@github.com",
        "https://github.com:444/" + CANARY,
        "http://github.com/?p=" + CANARY,
        "github.com/" + CANARY + "\N{RIGHT-TO-LEFT OVERRIDE}",
    ]
    for text in texts:
        with pytest.raises(WalletError) as caught:
            wallet_site.page_host(text)
        assert CANARY not in str(caught.value)
        assert text not in str(caught.value)
