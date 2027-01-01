# keba-kecontact-p40

Async Python client for the **local** REST API of the KEBA KeContact P40 / P40 Pro
wallbox (the `v2` endpoints; used with REST API 2.4 to 2.6).

The P40 serves HTTPS on port 8443 with a self-signed certificate and JWT logins. The
client takes your `aiohttp.ClientSession`, which must not verify that certificate.

```python
import aiohttp
from keba_kecontact_p40 import KebaP40Client, certificate_fingerprint

async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False)) as session:
    # Optional: talk only to the host that shows the certificate seen now
    fingerprint = await certificate_fingerprint("192.0.2.50")
    client = KebaP40Client(
        "192.0.2.50", "my-password", session=session, fingerprint=fingerprint
    )

    info = await client.get_device_info()
    print(info.model_name, info.serial_number, await client.package_version())

    wallbox = await client.get_wallbox(info.serial_number)
    print(wallbox.state, wallbox.meter.power_mw if wallbox.meter else None)

    await client.close()  # logs out; the session stays yours
```

## What it does

| | |
|---|---|
| Identity, without a login | `is_p40`, `reported_serial`, `api_version` |
| Login | `login`, `logout`; the access token is refreshed, and a full login follows only when the refresh token is rejected |
| Reading | `get_device_info`, `get_wallboxes`, `get_own_wallbox`, `get_wallbox`, `get_sessions`, `get_load_management`, `package_version` |
| Charging | `start_charging` (optionally with an RFID token), `stop_charging`, `set_availability`, `unlock`, `lock`, `set_phases` |
| Limits | `set_load_management` (the installation's limit, kept across restarts), `set_max_current` (charge point profile) |
| Firmware | `check_update`, `request_update`, `update_status` |
| System | `reboot` |

Values keep the units of the API, named in the field: `max_current_ma`, `energy_mwh`,
`temperature_centi_c`, `start_date_ms`.

`DeviceInfo.model_name` reads the product key the way KEBA's catalogue describes the
variant: `KC-P40-16EU0-C6S1AM00-LS1R1101BL0-BK00` becomes
`KeContact P40 Black (11kW-3phase | cable 6m | BLE-WLAN | RFID | MID)`.

## Errors

Every method raises a `KebaP40Error` when it fails:

| | |
|---|---|
| `KebaP40ConnectionError` | the wallbox cannot be reached, or does not answer in time |
| `KebaP40AuthError` | it rejects the password (HTTP 401 to the login, nothing else) |
| `KebaP40CertificateError` | it shows another certificate than the pinned one; nothing was sent (a subclass of the auth error) |
| `KebaP40RejectedError` | it answers a command with anything but an explicit yes, or with a client error (HTTP 400, 404, 409) |
| `KebaP40Error` | anything else: an HTTP error, an answer that cannot be read |

Two reads return `None` instead, because a P40 may simply not say: `reported_serial`
and `api_version`. Error texts never quote the request's query or the answer, which can
carry an RFID token or the login tokens.

## Changes in 0.2.0

- New: certificate pinning, the checks without a login, device information with the
  model name, sessions, the software package version, firmware updates, restart,
  writing the load management, `logout`.
- An expired access token is renewed with the refresh token instead of a new login.
- Commands raise `KebaP40RejectedError` unless the wallbox accepts them (0.1.0 took any
  answer as a yes). `lock`, `set_phases` and `set_max_current` are as they were.
- A login that fails for another reason than the password raises `KebaP40Error`, not
  `KebaP40AuthError`.
- `Wallbox` gained `raw_state` and the switch contacts, `LoadManagement` the nominal
  voltage, and reads numbers the wallbox sends as text.
- `GET /v2/configs/lmgmt/` is asked with the trailing slash the wallbox's API lists.
