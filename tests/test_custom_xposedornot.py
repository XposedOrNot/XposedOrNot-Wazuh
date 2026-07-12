"""Unit tests for the XposedOrNot Wazuh integration.

All network calls are mocked; the sqlite cache runs against a temp file.
Mirrors the pytest convention of wazuh/wazuh integrations/tests (4.x).
"""

import importlib.util
import json
import os
import sys
import time
from unittest.mock import MagicMock, patch

import pytest

HERE = os.path.dirname(__file__)
SCRIPT = os.path.join(HERE, "..", "integrations", "custom-xposedornot.py")
FIXTURES = os.path.join(HERE, "fixtures")

spec = importlib.util.spec_from_file_location("custom_xposedornot", SCRIPT)
xon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(xon)


def fixture(name):
    with open(os.path.join(FIXTURES, name)) as fh:
        return json.load(fh)


FREE_PAYLOAD = {
    "BreachMetrics": {"risk": [{"risk_label": "High", "risk_score": 80}]},
    "ExposedBreaches": {
        "breaches_details": [
            {
                "breach": "Sysco",
                "xposed_date": "2026",
                "xposed_records": "2699339",
                "password_risk": "unknown",
                "xposed_data": "Email addresses;Names",
            },
            {
                "breach": "Yahoo",
                "xposed_date": "2013",
                "xposed_records": "3000000000",
                "password_risk": "plaintextpassword",
                "xposed_data": "Email addresses;Passwords",
            },
        ]
    },
}


class Resp:
    def __init__(self, status_code=200, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}

    def json(self):
        return self._payload


@pytest.fixture
def cache_path(tmp_path):
    return str(tmp_path / "xon-cache.db")


# ---------------------------------------------------------------------------
# email extraction
# ---------------------------------------------------------------------------
def test_extracts_from_known_fields_and_normalises():
    assert xon.extract_emails(fixture("alert_auth_success.json")) == ["test@example.com"]
    assert xon.extract_emails(fixture("alert_office365.json")) == ["user+tag@example.com"]


def test_extracts_via_regex_fallback():
    assert xon.extract_emails(fixture("alert_adduser_regex_fallback.json")) == [
        "new.hire@company.org"
    ]


def test_no_email_yields_nothing():
    assert xon.extract_emails(fixture("alert_no_email.json")) == []
    assert list(xon.process_alert(fixture("alert_no_email.json"), "", "/tmp/unused.db")) == []


# ---------------------------------------------------------------------------
# API + normalisation
# ---------------------------------------------------------------------------
def test_free_api_call_and_event(cache_path):
    alert = fixture("alert_auth_success.json")
    with patch.object(xon.requests, "get", return_value=Resp(200, FREE_PAYLOAD)) as mocked:
        events = list(xon.process_alert(alert, "", cache_path))
    mocked.assert_called_once()
    args, kwargs = mocked.call_args
    assert args[0] == xon.FREE_API
    assert kwargs["params"] == {"email": "test@example.com"}
    assert len(events) == 1
    payload = events[0]["xon"]
    assert events[0]["integration"] == "xposedornot"
    assert events[0]["xon_schema"] == 1
    assert payload["breaches_count"] == 2
    assert payload["password_risk_worst"] == "plaintextpassword"
    assert payload["first_year"] == "2013" and payload["latest_year"] == "2026"
    assert payload["email_masked"] == "t***@example.com"
    assert "test@example.com" not in json.dumps(events[0])


def test_plus_api_used_with_key_and_url_encoded(cache_path):
    alert = fixture("alert_office365.json")
    plus = {"breaches": [{"breach_id": "Sysco", "breached_date": "2026", "xposed_records": "5", "password_risk": "unknown", "xposed_data": "Email addresses"}]}
    with patch.object(xon.requests, "get", return_value=Resp(200, plus)) as mocked:
        events = list(xon.process_alert(alert, "SECRET", cache_path))
    args, kwargs = mocked.call_args
    assert args[0] == xon.PLUS_API + "/user%2Btag%40example.com"
    assert kwargs["headers"]["x-api-key"] == "SECRET"
    assert len(events) == 1
    assert "SECRET" not in json.dumps(events[0])


def test_clean_email_404_no_event(cache_path):
    alert = fixture("alert_auth_success.json")
    with patch.object(xon.requests, "get", return_value=Resp(404)):
        assert list(xon.process_alert(alert, "", cache_path)) == []


# ---------------------------------------------------------------------------
# cache, suppression, cooldown
# ---------------------------------------------------------------------------
def test_cache_hit_avoids_second_api_call(cache_path):
    alert = fixture("alert_auth_success.json")
    with patch.object(xon.requests, "get", return_value=Resp(200, FREE_PAYLOAD)) as mocked:
        list(xon.process_alert(alert, "", cache_path))
        assert mocked.call_count == 1
    # second run: cached result, but suppression also blocks re-alerting
    with patch.object(xon.requests, "get") as mocked:
        assert list(xon.process_alert(alert, "", cache_path)) == []
        mocked.assert_not_called()


def test_suppression_window_expires(cache_path):
    alert = fixture("alert_auth_success.json")
    with patch.object(xon.requests, "get", return_value=Resp(200, FREE_PAYLOAD)):
        assert len(list(xon.process_alert(alert, "", cache_path))) == 1
    # simulate the suppression window passing (cache TTL still valid)
    cache = xon.Cache(cache_path)
    cache.conn.execute(
        "UPDATE lookups SET alerted_ts = alerted_ts - ?", (xon.SUPPRESS_WINDOW + 10,)
    )
    cache.conn.commit()
    with patch.object(xon.requests, "get") as mocked:
        events = list(xon.process_alert(alert, "", cache_path))
        mocked.assert_not_called()  # still cached
    assert len(events) == 1  # re-alerted after window


def test_429_sets_cooldown_and_skips(cache_path):
    alert = fixture("alert_auth_success.json")
    with patch.object(
        xon.requests, "get", return_value=Resp(429, headers={"Retry-After": "300"})
    ) as mocked:
        assert list(xon.process_alert(alert, "", cache_path)) == []
        assert mocked.call_count == 1  # no retry loop inside the pipeline
    # cooldown persisted: next alert skips the API entirely
    with patch.object(xon.requests, "get") as mocked:
        assert list(xon.process_alert(alert, "", cache_path)) == []
        mocked.assert_not_called()


# ---------------------------------------------------------------------------
# payload + framing
# ---------------------------------------------------------------------------
def test_payload_capped_with_truncated_marker(cache_path):
    big = {
        "BreachMetrics": {"risk": [{"risk_label": "High", "risk_score": 80}]},
        "ExposedBreaches": {
            "breaches_details": [
                {
                    "breach": "Breach-%04d-%s" % (i, "x" * 40),
                    "xposed_date": "2020",
                    "xposed_records": "1000",
                    "password_risk": "unknown",
                    "xposed_data": "Email addresses",
                }
                for i in range(300)
            ]
        },
    }
    alert = fixture("alert_auth_success.json")
    with patch.object(xon.requests, "get", return_value=Resp(200, big)):
        events = list(xon.process_alert(alert, "", cache_path))
    payload = events[0]
    assert len(json.dumps(payload)) <= xon.MAX_PAYLOAD_BYTES
    assert payload["xon"]["truncated"] is True
    assert payload["xon"]["breaches_count"] == 300  # count survives truncation


def test_socket_framing_matches_stock_convention():
    with patch.object(xon, "socket") as mock_socket:
        sock = MagicMock()
        mock_socket.return_value = sock
        xon.send_msg({"integration": "xposedornot"}, agent={"id": "001", "name": "web-01", "ip": "10.0.0.5"})
    sent = sock.send.call_args[0][0].decode()
    assert sent.startswith("1:[001] (web-01) 10.0.0.5->xposedornot:{")
    with patch.object(xon, "socket") as mock_socket:
        sock = MagicMock()
        mock_socket.return_value = sock
        xon.send_msg({"integration": "xposedornot"}, agent={"id": "000"})
    assert sock.send.call_args[0][0].decode().startswith("1:xposedornot:{")
