"""Tests for KebaP40Client."""

import asyncio
import hashlib
from collections.abc import AsyncIterator
from typing import Any

import aiohttp
import pytest
from aioresponses import aioresponses
from yarl import URL

from keba_kecontact_p40 import (
    KebaP40AuthError,
    KebaP40CertificateError,
    KebaP40Client,
    KebaP40ConnectionError,
    KebaP40Error,
    KebaP40RejectedError,
    certificate_fingerprint,
)

BASE = "https://host:8443"
LOGIN = f"{BASE}/v2/jwt/login"
REFRESH = f"{BASE}/v2/jwt/refresh"
KEY = "KC-P40-16EU0-C6S1AM00-LS1R1101BL0-BK00"
ACCEPTED = {"acceptStatus": "ACCEPTED"}
REJECTED = {"acceptStatus": "REJECTED"}


@pytest.fixture
async def session() -> AsyncIterator[aiohttp.ClientSession]:
    async with aiohttp.ClientSession() as sess:
        yield sess


async def _logged_in(
    session: aiohttp.ClientSession, mock: aioresponses, **options: Any
) -> KebaP40Client:
    client = KebaP40Client("host", "pw", session=session, **options)
    mock.post(LOGIN, payload={"accessToken": "t", "refreshToken": "r"})
    await client.login()
    return client


def _sent(mock: aioresponses, method: str, url: str) -> list[Any]:
    """The requests made to one URL, in order."""
    return [
        call
        for (verb, target), calls in mock.requests.items()
        if verb == method and str(target).split("?")[0] == url
        for call in calls
    ]


# ----- logging in -----


async def test_login_stores_token(session: aiohttp.ClientSession) -> None:
    client = KebaP40Client("host", "pw", session=session)
    assert not client.logged_in
    with aioresponses() as mock:
        mock.post(LOGIN, payload={"accessToken": "tok", "refreshToken": "ref"})
        await client.login()
        body = _sent(mock, "POST", LOGIN)[0].kwargs["json"]
    assert client.logged_in
    assert body == {"username": "admin", "password": "pw"}


async def test_login_takes_the_password_later(session: aiohttp.ClientSession) -> None:
    client = KebaP40Client("host", session=session)
    with pytest.raises(KebaP40AuthError):  # none to send: nothing is sent
        await client.login()
    with aioresponses() as mock:
        mock.post(LOGIN, payload={"accessToken": "tok"})
        await client.login("later", username="installer")
        body = _sent(mock, "POST", LOGIN)[0].kwargs["json"]
    assert body == {"username": "installer", "password": "later"}


async def test_login_bad_credentials_raises_auth(
    session: aiohttp.ClientSession,
) -> None:
    client = KebaP40Client("host", "pw", session=session)
    with aioresponses() as mock:
        mock.post(LOGIN, status=401)
        with pytest.raises(KebaP40AuthError):
            await client.login()


@pytest.mark.parametrize(
    "answer",
    [{"status": 503}, {"status": 500}, {"payload": {"unexpected": "shape"}}],
)
async def test_a_failed_login_is_no_verdict_on_the_password(
    session: aiohttp.ClientSession, answer: dict[str, Any]
) -> None:
    """Only 401 says the password is wrong; the rate limit answers 503."""
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(LOGIN, **answer)
        with pytest.raises(KebaP40Error) as raised:
            await client.login()
        assert not isinstance(raised.value, KebaP40AuthError)
        # the token in use stays in use
        mock.get(f"{BASE}/v2/wallboxes", payload=[])
        assert await client.get_wallboxes() == []
        headers = _sent(mock, "GET", f"{BASE}/v2/wallboxes")[0].kwargs["headers"]
    assert headers == {"Authorization": "Bearer t"}


async def test_connection_error_raised(session: aiohttp.ClientSession) -> None:
    client = KebaP40Client("host", "pw", session=session)
    with aioresponses() as mock:
        mock.post(LOGIN, exception=aiohttp.ClientError())
        with pytest.raises(KebaP40ConnectionError):
            await client.login()


async def test_timeout_is_a_connection_error(session: aiohttp.ClientSession) -> None:
    client = KebaP40Client("host", "pw", session=session)
    with aioresponses() as mock:
        mock.post(LOGIN, exception=TimeoutError())
        with pytest.raises(KebaP40ConnectionError):
            await client.login()


async def test_a_request_logs_in_by_itself(session: aiohttp.ClientSession) -> None:
    client = KebaP40Client("host", "pw", session=session)
    with aioresponses() as mock:
        mock.post(LOGIN, payload={"accessToken": "tok"})
        mock.get(f"{BASE}/v2/wallboxes", payload={"wallboxes": []})
        assert await client.get_wallboxes() == []


# ----- the tokens -----


async def test_an_expired_token_is_refreshed(session: aiohttp.ClientSession) -> None:
    url = f"{BASE}/v2/wallboxes"
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(url, status=401)
        mock.post(REFRESH, payload={"accessToken": "t2"})
        mock.get(url, payload={"wallboxes": []})
        assert await client.get_wallboxes() == []
        assert len(_sent(mock, "POST", LOGIN)) == 1  # no second login
        refresh = _sent(mock, "POST", REFRESH)[0].kwargs["headers"]
        retry = _sent(mock, "GET", url)[1].kwargs["headers"]
    assert refresh == {"Authorization": "Bearer r"}
    assert retry == {"Authorization": "Bearer t2"}


@pytest.mark.parametrize("status", [401, 422])
async def test_a_rejected_refresh_token_logs_in_again(
    session: aiohttp.ClientSession, status: int
) -> None:
    url = f"{BASE}/v2/wallboxes"
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(url, status=401)
        mock.post(REFRESH, status=status)
        mock.post(LOGIN, payload={"accessToken": "t3", "refreshToken": "r3"})
        mock.get(url, payload={"wallboxes": []})
        assert await client.get_wallboxes() == []
        retry = _sent(mock, "GET", url)[1].kwargs["headers"]
    assert retry == {"Authorization": "Bearer t3"}


async def test_a_changed_password_raises_auth(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes", status=401)
        mock.post(REFRESH, status=401)
        mock.post(LOGIN, status=401)
        with pytest.raises(KebaP40AuthError):
            await client.get_wallboxes()


async def test_a_failed_refresh_mints_no_new_tokens(
    session: aiohttp.ClientSession,
) -> None:
    """The rate limit's 503 must not be answered with a login per request."""
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes", status=401)
        mock.post(REFRESH, status=503)
        with pytest.raises(KebaP40Error) as raised:
            await client.get_wallboxes()
        assert len(_sent(mock, "POST", LOGIN)) == 1
    assert not isinstance(raised.value, KebaP40AuthError)


async def test_a_second_401_is_an_error(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes", status=401)
        mock.post(REFRESH, payload={"accessToken": "t2"})
        mock.get(f"{BASE}/v2/wallboxes", status=401)
        with pytest.raises(KebaP40Error):
            await client.get_wallboxes()


async def test_logout_revokes_the_tokens_and_never_raises(
    session: aiohttp.ClientSession,
) -> None:
    url = f"{BASE}/v2/jwt/logout"
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(url, status=500)
        await client.close()
        body = _sent(mock, "POST", url)[0].kwargs["json"]
    assert body == {"refreshToken": "r"}
    assert not client.logged_in


# ----- the certificate, and what an error may say -----


async def test_server_error_raises_keba_error(
    session: aiohttp.ClientSession,
) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes", status=500)
        with pytest.raises(KebaP40Error):
            await client.get_wallboxes()


async def test_an_answer_that_is_no_json_raises(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes", body="<html>", content_type="text/html")
        with pytest.raises(KebaP40Error):
            await client.get_wallboxes()


async def test_no_request_follows_a_redirect(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes", status=302)
        with pytest.raises(KebaP40Error):
            await client.get_wallboxes()
        calls = [call for calls in mock.requests.values() for call in calls]
    assert all(call.kwargs["allow_redirects"] is False for call in calls)
    assert all(call.kwargs["ssl"] is True for call in calls)  # as the session says


async def test_a_pinned_client_checks_every_request(
    session: aiohttp.ClientSession,
) -> None:
    fingerprint = "ab" * 32
    with aioresponses() as mock:
        client = await _logged_in(session, mock, fingerprint=fingerprint)
        mock.get(f"{BASE}/serialnumber", body="21900042")
        mock.get(f"{BASE}/version", payload="2.6.0")
        mock.get(f"{BASE}/v2/wallboxes", payload=[])
        await client.reported_serial()
        await client.api_version()
        await client.get_wallboxes()
        calls = [call for calls in mock.requests.values() for call in calls]
    assert len(calls) == 4
    for call in calls:
        assert call.kwargs["ssl"].fingerprint == bytes.fromhex(fingerprint)


@pytest.mark.parametrize(
    "call", ["login", "reported_serial", "api_version", "is_p40", "get_wallboxes"]
)
async def test_another_certificate_raises(
    session: aiohttp.ClientSession, call: str
) -> None:
    other = aiohttp.ServerFingerprintMismatch(b"a", b"b", "host", 8443)
    client = KebaP40Client("host", "pw", session=session, fingerprint="ab" * 32)
    with aioresponses() as mock:
        for path in ("/v2/jwt/login", "/serialnumber", "/version", "/v2/wallboxes"):
            mock.post(f"{BASE}{path}", exception=other)
            mock.get(f"{BASE}{path}", exception=other)
        with pytest.raises(KebaP40CertificateError):
            await getattr(client, call)()


async def test_an_error_does_not_quote_the_rfid_token(
    session: aiohttp.ClientSession,
) -> None:
    """aiohttp's errors quote the URL, whose query carries the token."""
    url = f"{BASE}/v2/wallboxes/S1/start-charging?id=SECRET"
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(url, exception=aiohttp.ClientError(f"Cannot connect to {url}"))
        with pytest.raises(KebaP40ConnectionError) as raised:
            await client.start_charging("S1", "SECRET")
    assert "SECRET" not in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__suppress_context__


async def test_certificate_fingerprint(monkeypatch: pytest.MonkeyPatch) -> None:
    class Writer:
        closed = False

        def get_extra_info(self, name: str) -> Any:
            assert name == "ssl_object"
            return self

        def getpeercert(self, binary_form: bool = False) -> bytes:
            return b"certificate"

        def close(self) -> None:
            self.closed = True

    writer = Writer()
    seen: dict[str, Any] = {}

    async def connect(host: str, port: int, **options: Any) -> tuple[None, Writer]:
        seen.update(host=host, port=port, **options)
        return None, writer

    monkeypatch.setattr(asyncio, "open_connection", connect)
    assert (
        await certificate_fingerprint("host")
        == hashlib.sha256(b"certificate").hexdigest()
    )
    assert writer.closed
    assert (seen["host"], seen["port"]) == ("host", 8443)
    assert not seen["ssl"].check_hostname  # self-signed: nothing to verify it by


async def test_certificate_fingerprint_of_an_unreachable_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def connect(*args: Any, **options: Any) -> None:
        raise ConnectionRefusedError

    monkeypatch.setattr(asyncio, "open_connection", connect)
    with pytest.raises(KebaP40ConnectionError):
        await certificate_fingerprint("host")


# ----- without a login -----


@pytest.mark.parametrize("body", ["21900042", '"21900042"\n'])
async def test_reported_serial_is_asked_once(
    session: aiohttp.ClientSession, body: str
) -> None:
    client = KebaP40Client("host", session=session)
    with aioresponses() as mock:
        mock.get(f"{BASE}/serialnumber", body=body)
        assert await client.reported_serial() == "21900042"
        assert await client.reported_serial() == "21900042"
        assert not _sent(mock, "GET", f"{BASE}/serialnumber")[0].kwargs["headers"]


async def test_no_reported_serial_is_no_error(session: aiohttp.ClientSession) -> None:
    client = KebaP40Client("host", session=session)
    with aioresponses() as mock:
        mock.get(f"{BASE}/serialnumber", status=500)
        mock.get(f"{BASE}/serialnumber", exception=aiohttp.ClientError())
        assert await client.reported_serial() is None
        assert await client.reported_serial() is None


async def test_api_version(session: aiohttp.ClientSession) -> None:
    client = KebaP40Client("host", session=session)
    with aioresponses() as mock:
        mock.get(f"{BASE}/version", payload="2.6.0")
        mock.get(f"{BASE}/version", status=500)
        mock.get(f"{BASE}/version", payload={"not": "a version"})
        assert await client.api_version() == "2.6.0"
        assert await client.api_version() is None
        assert await client.api_version() is None


@pytest.mark.parametrize(
    ("serial", "version", "expected"),
    [
        ({"body": "21900042"}, None, True),
        # REST API 2.4.0 can answer /serialnumber with HTTP 500
        ({"status": 500}, {"body": '"2.4.0"'}, True),
        ({"status": 500}, {"status": 404}, False),
        ({"body": "<html>hello</html>"}, {"body": "<html>hello</html>"}, False),
    ],
)
async def test_is_p40(
    session: aiohttp.ClientSession,
    serial: dict[str, Any],
    version: dict[str, Any] | None,
    expected: bool,
) -> None:
    client = KebaP40Client("host", session=session)
    with aioresponses() as mock:
        mock.get(f"{BASE}/serialnumber", **serial)
        if version:
            mock.get(f"{BASE}/version", **version)
        assert await client.is_p40() is expected
        assert not _sent(mock, "POST", LOGIN)  # asked before a password is sent


# ----- reading -----


@pytest.mark.parametrize("wrapped", [True, False])
async def test_get_wallboxes(session: aiohttp.ClientSession, wrapped: bool) -> None:
    listed = [{"serialNumber": "S1", "state": "IDLE"}, {"serialNumber": "S2"}]
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(
            f"{BASE}/v2/wallboxes", payload={"wallboxes": listed} if wrapped else listed
        )
        wallboxes = await client.get_wallboxes()
    assert [wb.serial_number for wb in wallboxes] == ["S1", "S2"]


async def test_get_wallboxes_needs_a_list(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes", payload={"error": "busy"})
        with pytest.raises(KebaP40Error):
            await client.get_wallboxes()


@pytest.mark.parametrize(
    ("listed", "serial", "expected"),
    [
        (["S1", "S2"], "S2", "S2"),
        (["S1", "S2"], "S3", None),  # none of them: commands must not go to a guess
        (["S1"], None, "S1"),
        (["S1", "S2"], None, None),
        ([], None, None),
    ],
)
async def test_get_own_wallbox(
    session: aiohttp.ClientSession,
    listed: list[str],
    serial: str | None,
    expected: str | None,
) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(
            f"{BASE}/v2/wallboxes", payload=[{"serialNumber": name} for name in listed]
        )
        own = await client.get_own_wallbox(serial)
    assert (own.serial_number if own else None) == expected


async def test_get_wallbox(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(
            f"{BASE}/v2/wallboxes/S1",
            payload={"state": "A_NEW_STATE", "x11active": True},
        )
        wb = await client.get_wallbox("S1")
    assert wb.serial_number == "S1"  # the one asked for
    assert (wb.state, wb.raw_state) == (None, "A_NEW_STATE")
    assert wb.x11_active is True


async def test_get_wallbox_needs_a_state(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/v2/wallboxes/S1", payload={"message": "try later"})
        with pytest.raises(KebaP40Error):
            await client.get_wallbox("S1")


async def test_get_device_info(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/serialnumber", body="21900042")
        mock.get(f"{BASE}/version", payload="2.6.0")
        mock.get(
            f"{BASE}/v2/wallboxes",
            payload=[
                {"serialNumber": "21900041", "model": "another"},
                {"serialNumber": "21900042", "model": KEY},
            ],
        )
        mock.get(
            f"{BASE}/v2/configs/system/device_info",
            payload={"configs": [{"key": "revision", "value": " 07 "}]},
        )
        mock.get(
            f"{BASE}/v2/configs/network",
            payload={
                "data": [
                    {"name": "eth0", "macAddr": "00:60:B5:00:00:01"},
                    {"name": "lo", "macAddr": "00:00:00:00:00:00"},
                    {"name": "wlan0", "macAddr": "00:60:b5:00:00:02"},
                ]
            },
        )
        info = await client.get_device_info()
    assert info.serial_number == "21900042"
    assert info.model == KEY
    assert info.model_name.startswith("KeContact P40 Black (11kW-3phase")
    assert info.api_version == "2.6.0"
    assert info.url == BASE == client.url
    assert info.hw_version == "07"
    assert info.mac_addresses == ("00:60:b5:00:00:01", "00:60:b5:00:00:02")


async def test_get_device_info_with_what_an_old_wallbox_says(
    session: aiohttp.ClientSession,
) -> None:
    """No serial number without a login, and none of the optional answers."""
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/serialnumber", status=500)
        mock.get(f"{BASE}/version", status=500)
        mock.get(f"{BASE}/v2/wallboxes", payload=[{"serialNumber": 21900042}])
        mock.get(f"{BASE}/v2/configs/system/device_info", status=500)
        mock.get(f"{BASE}/v2/configs/network", status=404)
        info = await client.get_device_info()
    assert info.serial_number == "21900042"
    assert (info.model, info.api_version) == ("KEBA P40", None)
    assert (info.hw_version, info.mac_addresses) == (None, ())


async def test_get_device_info_needs_the_own_wallbox(
    session: aiohttp.ClientSession,
) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(f"{BASE}/serialnumber", body="21900042")
        mock.get(f"{BASE}/version", payload="2.6.0")
        mock.get(f"{BASE}/v2/wallboxes", payload=[{"serialNumber": "21900041"}])
        with pytest.raises(KebaP40Error):
            await client.get_device_info()


async def test_get_load_management(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(
            f"{BASE}/v2/configs/lmgmt/",
            payload={"configs": [{"key": "max_available_current", "value": "16000"}]},
        )
        lm = await client.get_load_management()
    assert lm.max_available_current_ma == 16000
    assert lm.min_default_current_ma is None


async def test_get_sessions(session: aiohttp.ClientSession) -> None:
    url = f"{BASE}/v2/sessions"
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(
            f"{url}?filters=SOCKET_SERIAL_NUMBER%3DS1&limit=5"
            "&orderDir=DESC&orderField=SESSION_START_DATE",
            payload={"sessions": [{"id": 7, "status": "CLOSED", "tokenId": "04AB"}]},
        )
        mock.get(
            f"{url}?limit=10&orderDir=DESC&orderField=SESSION_START_DATE",
            payload={"sessions": "none"},
        )
        sessions = await client.get_sessions("S1", limit=5)
        assert await client.get_sessions() == []
    assert [(s.id, s.status, s.token_id) for s in sessions] == [(7, "CLOSED", "04AB")]


async def test_package_version(session: aiohttp.ClientSession) -> None:
    url = f"{BASE}/v2/configs/system/application_version_package"
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(
            url,
            payload={
                "configs": [{"key": "application_version_package", "value": "1.6.0"}]
            },
        )
        mock.get(url, payload={"configs": []})
        assert await client.package_version() == "1.6.0"
        assert await client.package_version() is None


# ----- firmware updates -----


async def test_check_update(session: aiohttp.ClientSession) -> None:
    url = f"{BASE}/v2/updates/portal/check"
    offer = {"location": "https://example.invalid/KC-P40-SW-V1.6.0_1.raucb"}
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(url, payload=offer)
        mock.post(url, status=204)
        mock.post(url, payload={})  # an empty answer is a failed check, not "none"
        assert await client.check_update("de") == offer
        assert await client.check_update() is None
        with pytest.raises(KebaP40Error):
            await client.check_update()
        body = _sent(mock, "POST", url)[0].kwargs["json"]
    assert body == {"language": "de"}


async def test_request_update_sends_what_the_app_sends(
    session: aiohttp.ClientSession,
) -> None:
    url = f"{BASE}/v2/updates/request"
    offer = {
        "location": "https://example.invalid/update.raucb",
        "signature": "sig",
        "retries": 3,
        "description": None,
        "downloadDate": "2027-01-01T00:00:00Z",  # left out: it starts at once
        "installDate": "2027-01-02T00:00:00Z",
    }
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(url, payload=ACCEPTED)
        mock.post(url, payload=REJECTED)
        await client.request_update(offer)
        with pytest.raises(KebaP40RejectedError):
            await client.request_update(offer)
        body = _sent(mock, "POST", url)[0].kwargs["json"]
    assert body == {
        "location": "https://example.invalid/update.raucb",
        "signature": "sig",
        "retries": 3,
    }


async def test_update_status(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.get(
            f"{BASE}/v2/updates/request/status",
            payload={"updateProcessStatus": "INSTALLED"},
        )
        assert await client.update_status() == {"updateProcessStatus": "INSTALLED"}


# ----- commands -----


async def test_start_and_stop_charging(session: aiohttp.ClientSession) -> None:
    """Both answer with the wallbox itself, not with an accept status."""
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(f"{BASE}/v2/wallboxes/S1/start-charging", payload=ACCEPTED)
        mock.post(
            f"{BASE}/v2/wallboxes/S1/start-charging?id=04AB",
            payload={"serialNumber": "S1", "state": "CHARGING"},
        )
        mock.post(
            f"{BASE}/v2/wallboxes/S1/stop-charging", payload={"serialNumber": "S1"}
        )
        await client.start_charging("S1")
        await client.start_charging("S1", "04AB")
        await client.stop_charging("S1")


@pytest.mark.parametrize(
    "answer", [{}, REJECTED, {"serialNumber": "S2"}, ["S1"], {"acceptStatus": None}]
)
async def test_anything_but_a_yes_is_a_refusal(
    session: aiohttp.ClientSession, answer: Any
) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(f"{BASE}/v2/wallboxes/S1/stop-charging", payload=answer)
        with pytest.raises(KebaP40RejectedError):
            await client.stop_charging("S1")


async def test_a_wallbox_record_is_no_yes_to_other_commands(
    session: aiohttp.ClientSession,
) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(f"{BASE}/v2/wallboxes/S1/unlock", payload={"serialNumber": "S1"})
        with pytest.raises(KebaP40RejectedError):
            await client.unlock("S1")


async def test_set_availability_sends_body(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        url = f"{BASE}/v2/wallboxes/S1/change-availability"
        mock.post(url, payload={"serialNumber": "S1", "state": "UNAVAILABLE"})
        await client.set_availability("S1", False)
        body = _sent(mock, "POST", url)[0].kwargs["json"]
    assert body == {"available": False}


async def test_unlock_and_reboot(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(f"{BASE}/v2/wallboxes/S1/unlock", payload=ACCEPTED)
        mock.post(f"{BASE}/v2/systems/reboot", payload=ACCEPTED)
        await client.unlock("S1")
        await client.reboot()


async def test_set_load_management(session: aiohttp.ClientSession) -> None:
    url = f"{BASE}/v2/configs/lmgmt/"
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.put(url, payload=ACCEPTED)
        mock.put(url, payload=REJECTED)
        await client.set_load_management({"max_available_current": 8000})
        with pytest.raises(KebaP40RejectedError):
            await client.set_load_management({"max_available_current": 99000})
        body = _sent(mock, "PUT", url)[0].kwargs["json"]
    assert body == {"configs": [{"key": "max_available_current", "value": 8000}]}


async def test_set_phases_uses_query_param(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(f"{BASE}/v2/wallboxes/S1/phase-toggle?numberOfPhases=1", payload={})
        mock.post(f"{BASE}/v2/wallboxes/S1/phase-toggle?numberOfPhases=3", payload={})
        await client.set_phases("S1", 1)
        await client.set_phases("S1", 3)


async def test_set_phases_rejects_invalid_count(
    session: aiohttp.ClientSession,
) -> None:
    client = KebaP40Client("host", "pw", session=session)
    with pytest.raises(ValueError, match="1 or 3"):
        await client.set_phases("S1", 2)


async def test_lock(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        mock.post(f"{BASE}/v2/wallboxes/S1/permanently-lock", payload={})
        await client.lock("S1")


async def test_set_max_current_builds_profile(session: aiohttp.ClientSession) -> None:
    with aioresponses() as mock:
        client = await _logged_in(session, mock)
        url = f"{BASE}/v2/profiles/chargepointmaxprofilezero"
        mock.post(url, payload={})
        await client.set_max_current(16000)
        body = mock.requests[("POST", URL(url))][-1].kwargs["json"]
    item = body["profileItems"][0]
    assert item["maxCurrentOffered"] == 16000
    assert item["startTime"] == "00:00:00"
    assert item["stopTime"] == "24:00:00"
    assert item["daysOfWeek"] == list(KebaP40Client._ALL_DAYS)
