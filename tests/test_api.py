"""Tests for the API transport layer."""

from pathlib import Path
from typing import Any, Optional
from unittest import mock

import pytest
import requests

import check_opnsense
from check_opnsense import CheckState, RequestError
from conftest import BASE_ARGS


class FakeResponse:
    """Minimal stand-in for a requests.Response."""

    def __init__(self, status_code: int = 200, payload: Optional[Any] = None, valid_json=True):
        self.status_code = status_code
        self.ok = status_code < 400
        self.is_redirect = 300 <= status_code < 400
        self._payload = payload if payload is not None else {}
        self._valid_json = valid_json

    def json(self) -> Any:
        """Return the decoded payload or fail like requests does on garbage."""
        if not self._valid_json:
            raise requests.exceptions.JSONDecodeError("Expecting value", "<html>", 0)
        return self._payload


@pytest.fixture
def check(build_check):
    """Build a check instance which does not run any mode on its own."""
    return build_check("updates")


def call_request(check_instance, response=None, exception=None, method="get"):
    """Invoke request() with the HTTP layer replaced by a canned result."""
    kwargs = {"side_effect": exception} if exception else {"return_value": response}
    with mock.patch("requests.request", **kwargs) as request_mock:
        return check_instance.request(check_instance.get_url("core/firmware/status"), method), (
            request_mock
        )


class TestUrl:
    """API URL construction."""

    def test_default_port(self, check):
        assert (
            check.get_url("core/firmware/status")
            == "https://opnsense.example.com:443/api/core/firmware/status"
        )

    def test_custom_port(self, build_check):
        check = build_check("updates", "-p", "8443")

        assert check.get_url("x").startswith("https://opnsense.example.com:8443/api/")

    @pytest.mark.parametrize("hostname", ["2001:db8::1", "[2001:db8::1]"])
    def test_ipv6_address(self, build_check, hostname):
        check = build_check("updates", "-H", hostname)

        assert check.get_url("x").startswith("https://[2001:db8::1]:443/api/")


class TestSuccess:
    """Successful API responses."""

    def test_get_returns_payload(self, check):
        data, _ = call_request(check, FakeResponse(payload={"status": "ok"}))

        assert data == {"status": "ok"}

    def test_post_returns_payload(self, check):
        data, _ = call_request(check, FakeResponse(payload={"status": "ok"}), method="post")

        assert data == {"status": "ok"}

    def test_certificate_is_verified_by_default(self, check):
        _, request_mock = call_request(check, FakeResponse())

        assert request_mock.call_args.kwargs["verify"] is True

    def test_insecure_disables_verification(self, build_check):
        check = build_check("updates", "-k")
        _, request_mock = call_request(check, FakeResponse())

        assert request_mock.call_args.kwargs["verify"] is False


class TestHttpErrors:
    """HTTP level failures."""

    @pytest.mark.parametrize(
        ("response", "expected"),
        [
            pytest.param(FakeResponse(401), "invalid API key or secret", id="401"),
            pytest.param(FakeResponse(403), "needs the privilege 'System: Firmware'", id="403"),
            pytest.param(FakeResponse(500), "HTTP error code was 500", id="500"),
            pytest.param(FakeResponse(valid_json=False), "not valid JSON", id="no-json"),
            pytest.param(FakeResponse(302), "redirected", id="redirect"),
        ],
    )
    def test_error(self, check, response, expected):
        with pytest.raises(RequestError, match=expected):
            call_request(check, response)

    def test_redirects_are_not_followed(self, check):
        _, request_mock = call_request(check, FakeResponse())

        assert request_mock.call_args.kwargs["allow_redirects"] is False


CERTIFICATE_ERROR = (
    "HTTPSConnectionPool(host='fw', port=443): Max retries exceeded (Caused by SSLError("
    "SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
    "self-signed certificate (_ssl.c:1000)')))"
)


class TestTransportErrors:
    """Connection level failures."""

    @pytest.mark.parametrize(
        ("exception", "expected"),
        [
            pytest.param(requests.exceptions.ConnectTimeout(), "timeout", id="connect-timeout"),
            pytest.param(requests.exceptions.ReadTimeout(), "timeout", id="read-timeout"),
            pytest.param(requests.exceptions.SSLError(), "Certificate validation failed", id="ssl"),
            pytest.param(
                requests.exceptions.SSLError(CERTIFICATE_ERROR),
                r"failed \(self-signed certificate\)",
                id="ssl-reason",
            ),
            pytest.param(requests.exceptions.ProxyError(), "Proxy", id="proxy"),
            pytest.param(
                requests.exceptions.ConnectionError("Failed to resolve 'fw'"),
                "resolve hostname",
                id="dns",
            ),
            pytest.param(
                requests.exceptions.ConnectionError("[Errno 111] Connection refused"),
                "Connection refused",
                id="refused",
            ),
            pytest.param(requests.exceptions.ConnectionError(), "Connection failed", id="other"),
        ],
    )
    def test_transport_error(self, check, exception, expected):
        with pytest.raises(RequestError, match=f"Could not connect to OPNsense: .*{expected}"):
            call_request(check, exception=exception)

    def test_failed_request_is_unknown(self, monkeypatch, run_cli):
        monkeypatch.setattr("requests.request", mock.Mock(side_effect=requests.ReadTimeout()))
        result = run_cli(*BASE_ARGS, "-m", "cpu")

        assert result.state is CheckState.UNKNOWN
        assert result.output == "[UNKNOWN] Could not connect to OPNsense: Connection timeout"


def test_version_is_consistent():
    """The advertised version must match the one documented in the file header."""
    source = Path(check_opnsense.__file__).read_text(encoding="utf-8")
    header_version = next(
        line.split(":", 1)[1].strip()
        for line in source.splitlines()
        if line.startswith("# Version")
    )

    assert check_opnsense.VERSION == header_version
