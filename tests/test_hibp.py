"""Tests for the HIBP client, using fake HTTP responses only."""

import hashlib
import traceback

import pytest
import requests

from breachwatch import hibp

PASSWORD = "password"
PREFIX = "5BAA6"
SUFFIX = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
OTHER = "0018A45C4D1DEF81644B54AB7F969B88D65"


class FakeSession:
    """Records requests and replays one response or exception."""

    def __init__(self, body="", status=200, error=None):
        self.body, self.status, self.error = body, status, error
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error is not None:
            raise self.error
        response = requests.Response()
        response.status_code = self.status
        response._content = self.body.encode()
        response.encoding = "utf-8"
        return response


def test_split_hash_matches_known_sha1():
    assert hibp.split_hash(PASSWORD) == (PREFIX, SUFFIX)


def test_request_sends_only_the_prefix_and_expected_headers():
    session = FakeSession(f"{SUFFIX}:3")
    hibp.breach_count(PASSWORD, timeout=2.5, session=session)

    ((url, kwargs),) = session.calls
    assert url == f"https://api.pwnedpasswords.com/range/{PREFIX}"
    assert kwargs["headers"]["Add-Padding"] == "true"
    assert kwargs["headers"]["User-Agent"].startswith("breachwatch/")
    assert kwargs["timeout"] == 2.5
    assert kwargs["allow_redirects"] is False

    sent = repr(session.calls)
    assert PASSWORD not in sent.replace("api.pwnedpasswords.com", "")
    assert SUFFIX not in sent


def test_exact_suffix_match_returns_its_count():
    session = FakeSession(f"{OTHER}:7\r\n{SUFFIX}:9545824\r\n")
    assert hibp.breach_count(PASSWORD, session=session) == 9545824


def test_suffix_match_ignores_case():
    assert hibp.breach_count(PASSWORD, session=FakeSession(f"{SUFFIX.lower()}:4")) == 4


def test_near_miss_suffixes_do_not_match():
    last_changed = SUFFIX[:-1] + "9"
    first_changed = "2" + SUFFIX[1:]
    session = FakeSession(f"{last_changed}:10\n{first_changed}:20")
    assert hibp.breach_count(PASSWORD, session=session) == 0


def test_padding_entries_are_dropped():
    assert hibp.parse_range(f"{OTHER}:0\n{SUFFIX}:5") == {SUFFIX: 5}


def test_padding_entry_for_our_own_suffix_is_not_a_breach():
    assert hibp.breach_count(PASSWORD, session=FakeSession(f"{SUFFIX}:0")) == 0


def test_response_with_only_padding_is_valid():
    assert hibp.parse_range(f"{OTHER}:0") == {}


@pytest.mark.parametrize(
    "body",
    [
        "",
        "\r\n\r\n",
        "<html>Sign in to Wi-Fi</html>",
        SUFFIX,
        f"{SUFFIX}:",
        f"{SUFFIX}:abc",
        f"{SUFFIX}:-1",
        f"{SUFFIX}:{'9' * 5000}",
        f"{SUFFIX[:-1]}:5",
        f"{SUFFIX}A:5",
        f"{'Z' * 35}:5",
        f"{OTHER}:5\ntruncated",
    ],
)
def test_malformed_response_is_an_error(body):
    with pytest.raises(hibp.HIBPError):
        hibp.breach_count(PASSWORD, session=FakeSession(body))


@pytest.mark.parametrize("status", [204, 301, 400, 403, 404, 429, 500, 503])
def test_unexpected_status_is_an_error(status):
    session = FakeSession(f"{SUFFIX}:1", status=status)
    with pytest.raises(hibp.HIBPError, match=str(status)):
        hibp.breach_count(PASSWORD, session=session)


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (requests.exceptions.ConnectTimeout, "timed out"),
        (requests.exceptions.ReadTimeout, "timed out"),
        (requests.exceptions.SSLError, "TLS"),
        (requests.exceptions.ConnectionError, "connect"),
        (requests.exceptions.ChunkedEncodingError, "failed"),
    ],
)
def test_network_errors_are_wrapped_without_details(error, message):
    session = FakeSession(error=error("sensitive detail"))
    with pytest.raises(hibp.HIBPError, match=message) as caught:
        hibp.breach_count(PASSWORD, session=session)
    assert "sensitive detail" not in "".join(traceback.format_exception(caught.value))


def test_default_transport_is_requests(monkeypatch):
    session = FakeSession(f"{SUFFIX}:1")
    monkeypatch.setattr(requests, "get", session.get)
    assert hibp.breach_count(PASSWORD) == 1
    assert session.calls[0][1]["timeout"] == hibp.DEFAULT_TIMEOUT


def test_non_ascii_passwords_hash_as_utf8():
    digest = hashlib.sha1("pässwörd".encode()).hexdigest().upper()
    assert "".join(hibp.split_hash("pässwörd")) == digest


def test_unpaired_surrogate_does_not_crash():
    assert len(hibp.split_hash("\ud800")[1]) == 35
