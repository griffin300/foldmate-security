"""The Wallet's site rule for address-bar text (round 06, Wallet W2; design sections 3.1 and 3.2).

A fill goes only where the item is bound. The page's host is read from the person's own browser
address bar (never from the page), turned into one exact host here, and compared with the hosts
the item is bound to. The rule is the same on every path: the worker's ops call it, and the host
calls it for the "bound here" check.

Accepted: a host, or https://host, with path, query and fragment ignored, port 443 (or none),
a trailing dot, any case, and a leading "www.". Refused: any other scheme (http first among them),
userinfo, another port, IP literals, localhost and the other non-public names, hosts that do not
normalise to one exact ASCII host, and text with control, format, separator or backslash
characters (hidden text in a bar is a lookalike waiting to happen). Subdomain binding needs a
public suffix list and is not in this module.

Every refusal is a fixed text. None repeats the bar text, so none can carry a value.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

from bot_shell.wallet import WalletError, host_of

MAX_BAR = 2048  # The bar's text is read up to this long; a longer text is refused.
DEFAULT_PORT = "443"
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*")
_AUTHORITY_END = "/?#"

NOT_HTTPS = "Fills work only on https pages."
UNREADABLE = "Foldmate can't tell which site this page is, so nothing was filled."
EXACT = "Check the site field."


def page_host(bar: Any) -> str:
    """The host the bar shows, as the browser would resolve it: lowercase ASCII.

    Raises WalletError with a fixed text when the bar does not show one plain https host.
    """
    if not isinstance(bar, str) or not 1 <= len(bar) <= MAX_BAR:
        raise WalletError(UNREADABLE)
    text = unicodedata.normalize("NFC", bar)
    if "\\" in text or any(unicodedata.category(ch)[0] in "CZ" for ch in text):
        raise WalletError(UNREADABLE)
    scheme, separator, rest = text.partition("://")
    if separator and _SCHEME.fullmatch(scheme):
        if scheme.lower() != "https":
            raise WalletError(NOT_HTTPS)
    else:
        rest = text  # The scheme is hidden, as Chrome and Edge show https, or there is none.
    ends = [rest.find(mark) for mark in _AUTHORITY_END]
    cut = min([len(rest), *(at for at in ends if at != -1)])
    authority = rest[:cut]
    if not authority or any(mark in authority for mark in "@[]"):
        raise WalletError(UNREADABLE)
    host, colon, port = authority.partition(":")
    if colon and port != DEFAULT_PORT:
        raise WalletError(UNREADABLE)
    if not host:
        raise WalletError(UNREADABLE)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise WalletError(UNREADABLE)
    try:
        return host_of(host)
    except WalletError:
        raise WalletError(UNREADABLE) from None


def bound_to(host: Any, sites: Iterable[str]) -> bool:
    """True when the page host is exactly one of the item's bound hosts. No subdomains."""
    try:
        wanted = host_of(host)
    except WalletError:
        return False
    bound: set[str] = set()
    for site in sites:
        try:
            bound.add(host_of(site))
        except WalletError:
            continue
    return wanted in bound


def bound_here(bar: Any, sites: Iterable[str]) -> bool:
    """True when the address bar's page is one of the item's bound hosts; False for any refusal."""
    try:
        host = page_host(bar)
    except WalletError:
        return False
    return bound_to(host, sites)


def exact_site(value: Any) -> str:
    """A bound host as the host passed it in: already in the stored form, or refused."""
    host = host_of(value)
    if value != host:
        raise WalletError(EXACT)
    return host
