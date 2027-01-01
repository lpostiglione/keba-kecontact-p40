"""Async REST client for the KEBA P40 / P40 Pro wallbox."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import ssl
from collections.abc import Mapping
from typing import Any

import aiohttp

from .exceptions import (
    KebaP40AuthError,
    KebaP40CertificateError,
    KebaP40ConnectionError,
    KebaP40Error,
    KebaP40RejectedError,
)
from .models import (
    DeviceInfo,
    LoadManagement,
    Session,
    Wallbox,
    config_text,
    network_macs,
)

_LOGGER = logging.getLogger(__name__)

# Seconds. The wallbox's own timeout is 60 s and the KEBA app waits 120 s; giving up
# early only makes its single-worker REST server do the work twice.
API_TIMEOUT = 30
_OK = (200, 201, 202)
# What the KEBA app sends of an update offer: without the download and install dates, so
# the wallbox starts at once
_UPDATE_REQUEST_KEYS = (
    "location",
    "checkDate",
    "retries",
    "retryInterval",
    "description",
    "signingCertificate",
    "signature",
)


async def certificate_fingerprint(
    host: str, port: int = 8443, *, ssl_context: ssl.SSLContext | None = None
) -> str:
    """SHA-256, as hex, of the certificate the host shows now. Sends nothing to it.

    The certificate is self-signed, so it is not verified: pass the fingerprint to
    KebaP40Client to talk only to the host that shows this certificate. `ssl_context` is
    for callers that keep a non-verifying context of their own.
    """
    if ssl_context is None:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
    try:
        async with asyncio.timeout(API_TIMEOUT):
            _, writer = await asyncio.open_connection(host, port, ssl=ssl_context)
    except (TimeoutError, OSError) as err:
        raise KebaP40ConnectionError(
            f"Cannot read the certificate of {host}: {type(err).__name__}"
        ) from err
    try:
        certificate = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        return hashlib.sha256(certificate).hexdigest()
    finally:
        writer.close()


class KebaP40Client:
    """Client for the local KEBA P40 REST API (v2 endpoints, REST API 2.4 to 2.6).

    Every method raises KebaP40Error or one of its subclasses when it fails:
    KebaP40ConnectionError when the wallbox cannot be reached, KebaP40AuthError when it
    rejects the password, KebaP40CertificateError when it shows another certificate than
    the pinned one, KebaP40RejectedError when it does not accept a command.
    """

    def __init__(
        self,
        host: str,
        password: str | None = None,
        *,
        session: aiohttp.ClientSession,
        username: str = "admin",
        port: int = 8443,
        fingerprint: str | None = None,
    ) -> None:
        """Initialize the client. The session is the caller's, and stays open.

        Without a fingerprint the session decides about TLS verification; the wallbox's
        certificate is self-signed, so that session must not verify it. With a
        fingerprint (see certificate_fingerprint) no request goes to a host that shows
        another certificate. The password can also be given to login(), for a caller
        that first wants to know whether the host is a P40 at all (is_p40).
        """
        self._session = session
        self._host = host
        self._username = username
        self._password = password
        self._base_url = f"https://{host}:{port}"
        # True: as the session is set up. No request follows a redirect: it could lead
        # to plain HTTP, where no certificate is shown.
        self._ssl: aiohttp.Fingerprint | bool = (
            True
            if fingerprint is None  # "" is a pin that nothing matches, not no pin
            else aiohttp.Fingerprint(bytes.fromhex(fingerprint))
        )
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self._token_lock = asyncio.Lock()
        self._logins = 0  # counts login() and logout(): whose tokens these are
        self._serial: str | None = None  # as /serialnumber reported it

    @property
    def url(self) -> str:
        """The base URL of the wallbox: its REST API and its web interface."""
        return self._base_url

    @property
    def logged_in(self) -> bool:
        """Whether a login succeeded and was not ended by logout()."""
        return self._access_token is not None

    # ----- the plumbing -----

    async def _fetch(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, str] | None = None,
        token: str | None = None,
        text: bool = False,
    ) -> tuple[int, Any]:
        """One request. Its status and, if that is a success, its body."""
        headers = {"Authorization": f"Bearer {token}"} if token else None
        try:
            async with asyncio.timeout(API_TIMEOUT):
                async with self._session.request(
                    method,
                    f"{self._base_url}{path}",
                    json=json,
                    params=params,
                    headers=headers,
                    ssl=self._ssl,
                    allow_redirects=False,
                    raise_for_status=False,  # the status is read here, also of an error
                ) as response:
                    if response.status not in _OK:
                        return response.status, None
                    if text:
                        return response.status, await response.text()
                    return response.status, await response.json()
        except aiohttp.ServerFingerprintMismatch:
            raise KebaP40CertificateError(
                f"The P40 at {self._host} shows another certificate"
            ) from None
        # Only the type, and no chained error: aiohttp's errors quote the whole URL,
        # whose query can carry an RFID token, and an answer that cannot be decoded can
        # carry the login tokens
        except (TimeoutError, aiohttp.ClientError) as err:
            if isinstance(err, aiohttp.ContentTypeError):
                raise KebaP40Error(f"{method} {path}: the answer is no JSON") from None
            raise KebaP40ConnectionError(
                f"{method} {path} failed: {type(err).__name__}"
            ) from None
        except ValueError:
            raise KebaP40Error(f"{method} {path}: the answer is no JSON") from None

    async def _request_status(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, str] | None = None,
        command: bool = False,
    ) -> tuple[int, Any]:
        """An authenticated request: 200, 201 or 202 with its body, or 204 with None.

        For a command, a client error is the wallbox's no to it (400, 404, 409).
        """
        logins = self._logins
        if not self._access_token:
            await self._renew_token(None)
        token = self._access_token
        status, data = await self._fetch(
            method, path, json=json, params=params, token=token
        )
        if status == 401:
            # Normal: the access token lives 15 minutes
            await self._renew_token(token)
            if self._logins != logins or not self._access_token:
                # Not sent again without a login, or as whoever logged in meanwhile
                raise KebaP40Error(
                    f"{method} {path}: logged out while it was under way"
                )
            status, data = await self._fetch(
                method, path, json=json, params=params, token=self._access_token
            )
        if command and 400 <= status < 500 and status not in (401, 403):
            raise KebaP40RejectedError(f"{method} {path} refused: HTTP {status}")
        if status != 204 and status not in _OK:
            raise KebaP40Error(f"{method} {path} failed: HTTP {status}")
        return status, data

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, str] | None = None,
    ) -> Any:
        """An authenticated request. Its body; None for "no content"."""
        return (await self._request_status(method, path, json=json, params=params))[1]

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """Like _request, but require a JSON object."""
        data = await self._request(method, path, json=json, params=params)
        if not isinstance(data, dict):
            raise KebaP40Error(f"Expected a JSON object from {path}")
        return data

    async def _command(
        self,
        what: str,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: Mapping[str, str] | None = None,
        serial: str | None = None,
    ) -> None:
        """Send a command. Anything but an explicit yes counts as refused.

        Commands answer {"acceptStatus": "ACCEPTED" | "REJECTED" | ...}. Some answer
        with the wallbox itself instead: with `serial`, its record counts as the yes.
        """
        _, result = await self._request_status(
            method, path, json=json, params=params, command=True
        )
        if isinstance(result, dict):
            if "acceptStatus" in result:
                if result["acceptStatus"] == "ACCEPTED":
                    return
            elif serial is not None and str(result.get("serialNumber")) == str(serial):
                return
        raise KebaP40RejectedError(f"The wallbox did not accept the request to {what}")

    # ----- logging in and out -----

    async def login(
        self, password: str | None = None, *, username: str | None = None
    ) -> None:
        """Log in, with the credentials given here or else those of the constructor.

        Raises KebaP40AuthError when the wallbox rejects the password. Any other failure
        (it cannot be reached, its rate limit answers 503) is no verdict on the password
        and raises KebaP40ConnectionError or KebaP40Error; a token in use stays in use.
        """
        # One at a time with a renewal and a logout: neither may mix its tokens in
        async with self._token_lock:
            await self._login(password, username)
            self._logins += 1

    async def _login(
        self, password: str | None = None, username: str | None = None
    ) -> None:
        """Log in. The caller holds the token lock."""
        username = self._username if username is None else username
        password = self._password if password is None else password
        if password is None:
            raise KebaP40AuthError("No password to log in with")
        status, data = await self._fetch(
            "POST",
            "/v2/jwt/login",
            json={"username": username, "password": password},
        )
        # 401 is the wallbox's documented answer to a wrong password
        if status == 401:
            raise KebaP40AuthError(f"The P40 at {self._host} rejected the password")
        if status != 200:
            raise KebaP40Error(
                f"Login to the P40 at {self._host} failed: HTTP {status}"
            )
        token = data.get("accessToken") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise KebaP40Error(
                f"The P40 at {self._host} answered the login without a token"
            )
        self._access_token = token
        self._refresh_token = data.get("refreshToken")
        # kept once they worked: the tokens in use are never those of other credentials
        self._username, self._password = username, password

    async def logout(self) -> None:
        """Revoke our tokens on the wallbox, as the KEBA app does. Never raises."""
        # After a renewal that is under way: its new token would undo the logout
        async with self._token_lock:
            access, refresh = self._access_token, self._refresh_token
            self._access_token = self._refresh_token = None
            self._logins += 1
            if not access or not refresh:
                return
            body = {"refreshToken": refresh}
            try:
                async with asyncio.timeout(10):
                    status, _ = await self._fetch(
                        "POST", "/v2/jwt/logout", json=body, token=access
                    )
                    if status != 401:
                        return
                    # The access token ran out. A new one by the refresh token only:
                    # a login would leave a new pair of tokens that nobody revokes
                    status, data = await self._fetch(
                        "POST", "/v2/jwt/refresh", token=refresh
                    )
                    access = data.get("accessToken") if isinstance(data, dict) else None
                    if status == 200 and isinstance(access, str) and access:
                        await self._fetch(
                            "POST", "/v2/jwt/logout", json=body, token=access
                        )
            # RuntimeError: the caller closed the session first
            except (TimeoutError, KebaP40Error, RuntimeError) as err:
                _LOGGER.debug("Logout from the P40 at %s failed: %r", self._host, err)

    async def close(self) -> None:
        """Log out. The session is the caller's and stays open."""
        await self.logout()

    async def _renew_token(self, stale: str | None) -> None:
        """Replace the access token `stale`: by the refresh token, or else by a login.

        As the KEBA app does it: one at a time, the refresh token is kept, and a full
        login follows only when the refresh token itself is rejected. Anything else (the
        rate limit's 503, a timeout) raises and leaves the tokens alone: logging in
        again on every failure would mint tokens without end.
        """
        async with self._token_lock:
            if self._access_token != stale:
                return  # another request renewed it while this one waited
            if not self._refresh_token:
                await self._login()
                return
            status, data = await self._fetch(
                "POST", "/v2/jwt/refresh", token=self._refresh_token
            )
            if status in (401, 422):
                await self._login()
                return
            token = data.get("accessToken") if isinstance(data, dict) else None
            if status != 200 or not isinstance(token, str) or not token:
                raise KebaP40Error(f"Token refresh failed: HTTP {status}")
            self._access_token = token

    # ----- what the wallbox says without a login -----

    async def reported_serial(self) -> str | None:
        """The serial number the host reports without a login, asked once.

        None when it reports none, which is no error: REST API 2.4.0 can answer with
        HTTP 500, and the wallbox list, which needs the login, names it then. Raises
        only KebaP40CertificateError.
        """
        if self._serial:  # one answer for every check made with it
            return self._serial
        try:
            status, text = await self._fetch("GET", "/serialnumber", text=True)
        except KebaP40CertificateError:
            raise
        except KebaP40Error as err:
            _LOGGER.debug("No serial number from the P40 at %s: %s", self._host, err)
            return None
        if status == 200:
            # Plain digits, or the same as a JSON string: one form for both
            self._serial = str(text).strip().strip('"') or None
        return self._serial

    async def api_version(self) -> str | None:
        """The version of the REST API, e.g. "2.5.1"; None when the wallbox names none.

        Raises only KebaP40CertificateError.
        """
        try:
            status, version = await self._fetch("GET", "/version")  # a JSON string
        except KebaP40CertificateError:
            raise
        except KebaP40Error as err:
            _LOGGER.debug("No API version from the P40 at %s: %s", self._host, err)
            return None
        return version if status == 200 and isinstance(version, str) else None

    async def is_p40(self) -> bool:
        """Whether the host answers like a P40. To be asked before a password is sent.

        True if it reports a serial number or a REST API version without a login, as a
        P40 does. REST API 2.4.0 can answer /serialnumber with HTTP 500, hence both.
        """
        if re.fullmatch(r"\d{6,}", await self.reported_serial() or ""):
            return True
        status, text = await self._fetch("GET", "/version", text=True)
        return status == 200 and bool(
            re.fullmatch(r'"?\d+\.\d+\.\d+[\w.+-]*"?', str(text).strip())
        )

    # ----- reading -----

    async def get_wallboxes(self) -> list[Wallbox]:
        """Return all wallboxes the host lists: itself, and those it manages."""
        data = await self._request("GET", "/v2/wallboxes")
        return [Wallbox.from_api(item) for item in self._listed(data, "wallboxes")]

    @staticmethod
    def _listed(data: Any, key: str) -> list[dict[str, Any]]:
        """The list in an answer: under `key`, or the answer itself.

        An empty list may be left out ({}). Any other object without the key is an
        error the wallbox reports, and a list is read whole or not at all: read in
        part, one wallbox of several could look like the only one.
        """
        if isinstance(data, dict):
            data = data.get(key, None if data else [])
        if not isinstance(data, list) or not all(
            isinstance(item, dict) for item in data
        ):
            raise KebaP40Error(f"Expected a list of {key}")
        return data

    async def get_own_wallbox(self) -> Wallbox | None:
        """The host's own wallbox from its list, never a guess: commands go to it.

        The one with the serial number the host reports without a login, or the only
        one if it reports none. None when the list does not settle which one it is.
        """
        serial = await self.reported_serial()
        wallboxes = await self.get_wallboxes()
        if not serial:  # only a lone wallbox can be it
            return wallboxes[0] if len(wallboxes) == 1 else None
        return next((w for w in wallboxes if w.serial_number == serial), None)

    async def get_wallbox(self, serial: str) -> Wallbox:
        """Return a single wallbox by serial number."""
        data = await self._request_json("GET", f"/v2/wallboxes/{serial}")
        if "serialNumber" not in data:  # an answer, but no wallbox to show
            raise KebaP40Error(f"The answer for wallbox {serial} is no wallbox")
        return Wallbox.from_api(data)

    async def get_device_info(self) -> DeviceInfo:
        """What the wallbox says about itself: serial number, model, versions.

        The model, and the serial number where /serialnumber gave none, come from a
        request that needs the login. Raises KebaP40Error when the host does not list
        its own wallbox: that is no usable connection.
        """
        version = await self.api_version()
        own = await self.get_own_wallbox()  # asks for the reported serial number
        serial = self._serial or (own.serial_number if own else None)
        if own is None or not serial:
            raise KebaP40Error(f"The P40 at {self._host} does not list its own wallbox")
        return DeviceInfo(
            serial_number=serial,
            model=own.model or "KEBA P40",
            api_version=version,
            url=self._base_url,
            # A wallbox that does not say leaves these empty
            hw_version=config_text(
                await self._optional("/v2/configs/system/device_info"), "revision"
            ),
            mac_addresses=network_macs(await self._optional("/v2/configs/network")),
        )

    async def _optional(self, path: str) -> Any:
        """A read whose failure is not worth failing for; None then."""
        try:
            return await self._request("GET", path)
        except KebaP40AuthError:
            raise
        except KebaP40Error as err:
            _LOGGER.debug("No answer from %s: %s", path, err)
            return None

    async def get_load_management(self) -> LoadManagement:
        """Return the load-management values: the current limits and the voltage."""
        return LoadManagement.from_api(
            await self._request_json("GET", "/v2/configs/lmgmt/")
        )

    async def get_sessions(
        self,
        serial: str | None = None,
        *,
        limit: int = 10,
        order_field: str = "SESSION_START_DATE",
        order_dir: str = "DESC",
    ) -> list[Session]:
        """Return charging sessions, newest first by default, of one wallbox or all."""
        params = {"limit": str(limit), "orderField": order_field, "orderDir": order_dir}
        if serial:
            params["filters"] = f"SOCKET_SERIAL_NUMBER={serial}"
        data = await self._request("GET", "/v2/sessions", params=params)
        # An answer that cannot be read is not "no sessions"
        return [Session.from_api(item) for item in self._listed(data, "sessions")]

    async def package_version(self) -> str | None:
        """The installed software package, e.g. "1.5.4"; None when it names none.

        This is what KEBA calls the firmware version, and what an update replaces.
        """
        return config_text(
            await self._request(
                "GET", "/v2/configs/system/application_version_package"
            ),
            "application_version_package",
        )

    # ----- firmware updates -----

    async def check_update(self, language: str = "en") -> dict[str, Any] | None:
        """Have the wallbox ask KEBA's portal for an update, as the KEBA app does.

        The offer (its "location", "description" and how to verify it), to be passed to
        request_update; None when the portal offers nothing newer. Raises when the check
        failed: the wallbox is offline, or the portal does not answer.
        """
        status, result = await self._request_status(
            "POST", "/v2/updates/portal/check", json={"language": language}
        )
        if status == 204:  # only this is "no update": an empty 200 is a failure
            return None
        if not isinstance(result, dict) or not result.get("location"):
            raise KebaP40Error("The update check answered without an offer")
        return result

    async def request_update(self, offer: Mapping[str, Any]) -> None:
        """Have the wallbox download, verify and install the update its check offered.

        It starts at once and restarts when it is done.
        """
        body = {
            key: offer[key]
            for key in _UPDATE_REQUEST_KEYS
            if offer.get(key) is not None
        }
        await self._command(
            "install the update", "POST", "/v2/updates/request", json=body
        )

    async def update_status(self) -> dict[str, Any]:
        """How far a requested update is.

        {"updateProcessStatus": ..., "firmwareDownloadPercent": ...}; the status is
        "INSTALLED" once it is done.
        """
        return await self._request_json("GET", "/v2/updates/request/status")

    # ----- commands -----

    _ALL_DAYS = (
        "MONDAY",
        "TUESDAY",
        "WEDNESDAY",
        "THURSDAY",
        "FRIDAY",
        "SATURDAY",
        "SUNDAY",
    )

    async def start_charging(self, serial: str, token_id: str | None = None) -> None:
        """Start a charging session, with the given RFID token or the default one."""
        await self._command(
            "start charging",
            "POST",
            f"/v2/wallboxes/{serial}/start-charging",
            params={"id": token_id} if token_id else None,
            serial=serial,
        )

    async def stop_charging(self, serial: str) -> None:
        """Stop the active charging session."""
        await self._command(
            "stop charging",
            "POST",
            f"/v2/wallboxes/{serial}/stop-charging",
            serial=serial,
        )

    async def set_phases(self, serial: str, number_of_phases: int) -> None:
        """Switch between single- (1) and three-phase (3) charging."""
        if number_of_phases not in (1, 3):
            raise ValueError(f"number_of_phases must be 1 or 3, got {number_of_phases}")
        await self._request(
            "POST",
            f"/v2/wallboxes/{serial}/phase-toggle",
            params={"numberOfPhases": str(number_of_phases)},
        )

    async def set_availability(self, serial: str, available: bool) -> None:
        """Put the wallbox in service, or out of it (its state is UNAVAILABLE then)."""
        await self._command(
            "change the availability",
            "POST",
            f"/v2/wallboxes/{serial}/change-availability",
            json={"available": available},
            serial=serial,
        )

    async def lock(self, serial: str) -> None:
        """Activate the permanently-locked socket feature."""
        await self._request("POST", f"/v2/wallboxes/{serial}/permanently-lock")

    async def unlock(self, serial: str) -> None:
        """Unlock the socket / release the connector (socket models only)."""
        await self._command(
            "unlock the socket", "POST", f"/v2/wallboxes/{serial}/unlock"
        )

    async def reboot(self) -> None:
        """Restart the whole wallbox."""
        await self._command("restart", "POST", "/v2/systems/reboot")

    async def set_load_management(self, values: Mapping[str, Any]) -> None:
        """Set load-management values by their keys, currents in mA.

        For example {"max_available_current": 8000}. This is the limit of the
        installation, which the wallbox keeps across restarts.
        """
        await self._command(
            "change the load management",
            "PUT",
            "/v2/configs/lmgmt/",
            json={
                "configs": [
                    {"key": key, "value": value} for key, value in values.items()
                ]
            },
        )

    async def set_max_current(self, milliamps: int) -> None:
        """Set the chargepoint max-current limit (OCPP ChargePointMaxProfile)."""
        await self._request(
            "POST",
            "/v2/profiles/chargepointmaxprofilezero",
            json={
                "profileItems": [
                    {
                        "maxCurrentOffered": milliamps,
                        "startTime": "00:00:00",
                        "stopTime": "24:00:00",
                        "daysOfWeek": list(self._ALL_DAYS),
                    }
                ]
            },
        )
