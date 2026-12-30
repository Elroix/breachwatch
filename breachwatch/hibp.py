"""k-anonymity client for the Have I Been Pwned "Pwned Passwords" range API.

Only the first five hex characters of the password's SHA-1 hash leave the
machine. The API returns every known suffix for that prefix, and the match is
made locally. SHA-1 is used because the API is indexed by it, not for storage.
"""

from __future__ import annotations

import hashlib
import re

import requests

from breachwatch import __version__

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
DEFAULT_TIMEOUT = 5.0
HEADERS = {
    "User-Agent": f"breachwatch/{__version__}",
    "Add-Padding": "true",
}

_PREFIX_LENGTH = 5
_LINE = re.compile(r"([0-9A-Fa-f]{35}):([0-9]{1,15})")


class HIBPError(Exception):
    """A breach lookup could not be completed. Messages are safe to display."""


def split_hash(password: str) -> tuple[str, str]:
    """Return the ``(prefix, suffix)`` of the password's uppercase SHA-1 hash."""
    # "surrogatepass" avoids a UnicodeEncodeError, which would carry the password.
    data = password.encode("utf-8", "surrogatepass")
    digest = hashlib.sha1(data, usedforsecurity=False).hexdigest().upper()
    return digest[:_PREFIX_LENGTH], digest[_PREFIX_LENGTH:]


def parse_range(body: str) -> dict[str, int]:
    """Parse a range response into ``{suffix: count}``, dropping padding.

    Padding entries have a count of 0 and are not real breaches. Any line that
    is not ``SUFFIX:COUNT`` fails the whole response, because skipping it could
    turn a breached password into a false "not found".
    """
    counts: dict[str, int] = {}
    seen_any = False
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _LINE.fullmatch(line)
        if match is None:
            raise HIBPError("The breach service returned a malformed response.")
        seen_any = True
        count = int(match.group(2))
        if count > 0:
            counts[match.group(1).upper()] = count
    if not seen_any:
        raise HIBPError("The breach service returned an empty response.")
    return counts


def _fetch_range(prefix: str, timeout: float, session: requests.Session | None) -> str:
    """Download the suffix list for a five-character hash prefix."""
    get = session.get if session is not None else requests.get
    failure: str
    try:
        response = get(
            API_URL.format(prefix=prefix),
            headers=HEADERS,
            timeout=timeout,
            allow_redirects=False,
        )
    except requests.exceptions.Timeout:
        failure = "The breach service timed out."
    except requests.exceptions.SSLError:
        failure = "Could not establish a trusted TLS connection to the breach service."
    except requests.exceptions.ConnectionError:
        failure = "Could not connect to the breach service."
    except requests.exceptions.RequestException:
        failure = "The breach service request failed."
    else:
        if response.status_code == 200:
            return response.text
        if response.status_code == 429:
            failure = "The breach service is rate limiting requests (HTTP 429)."
        else:
            failure = f"The breach service returned HTTP {response.status_code}."
    raise HIBPError(failure)


def breach_count(
    password: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    session: requests.Session | None = None,
) -> int:
    """Return how often the password appears in known breaches (0 if never).

    Raises:
        HIBPError: if the lookup fails or the response cannot be trusted.
    """
    prefix, suffix = split_hash(password)
    return parse_range(_fetch_range(prefix, timeout, session)).get(suffix, 0)
