"""Typed models for the KEBA P40 REST API."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class WallboxState(StrEnum):
    """Operational state of the wallbox (v2Wbstate)."""

    CHARGING = "CHARGING"
    IDLE = "IDLE"
    READY_FOR_CHARGING = "READY_FOR_CHARGING"
    RECOVER_FROM_ERROR = "RECOVER_FROM_ERROR"
    INSTALLER_MODE = "INSTALLER_MODE"
    SUSPENDED = "SUSPENDED"
    TOKEN_PROGRAMMING_MODE = "TOKEN_PROGRAMMING_MODE"
    UNRECOVERABLE_ERROR = "UNRECOVERABLE_ERROR"
    UNAVAILABLE = "UNAVAILABLE"
    OFFLINE = "OFFLINE"
    DEGRADED = "DEGRADED"


def parse_state(value: str | None) -> WallboxState | None:
    """Return the WallboxState for value.

    Returns None if value is None or not a recognised state string.
    """
    if value is None:
        return None
    try:
        return WallboxState(value)
    except ValueError:
        return None


@dataclass(frozen=True)
class MeterLine:
    """Per-phase line measurement. current is in mA, voltage in V."""

    phase: str | None
    current_ma: int | None
    voltage_v: int | None

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> MeterLine:
        return cls(
            phase=data.get("socketPhase"),
            current_ma=data.get("current"),
            voltage_v=data.get("voltage"),
        )


@dataclass(frozen=True)
class Meter:
    """Meter readings. Raw API units (mWh, mW, mA, 0.01 degC, cosphi*1000)."""

    energy_mwh: int | None
    power_mw: int | None
    power_factor: int | None
    phases_supported: int | None
    current_offered_ma: int | None
    temperature_centi_c: int | None
    lines: tuple[MeterLine, ...]

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> Meter:
        lines = data.get("lines")
        return cls(
            energy_mwh=data.get("meterValue"),
            power_mw=data.get("totalActivePower"),
            power_factor=data.get("totalPowerFactor"),
            phases_supported=data.get("phasesSupported"),
            current_offered_ma=data.get("currentOffered"),
            temperature_centi_c=data.get("temperature"),
            lines=tuple(
                MeterLine.from_api(line)
                for line in (lines if isinstance(lines, list) else [])
                if isinstance(line, dict)
            ),
        )


@dataclass(frozen=True)
class Wallbox:
    """A single wallbox (v2Wallbox)."""

    serial_number: str
    number: int | None
    model: str | None
    alias: str | None
    firmware_version: str | None
    firmware_version_metering: str | None
    firmware_version_safety: str | None
    ip_address: str | None
    state: WallboxState | None
    vehicle_plugged: bool | None
    session_active: bool | None
    max_current_ma: int | None
    max_phases: int | None
    phase_used: str | None
    permanently_locked: bool | None
    reserved: bool | None
    authorization_enabled: bool | None
    error_code: str | None
    meter: Meter | None
    # The switch contacts: X2 (phase switch output), X1.1 (output), X1.2 (input)
    x2_active: bool | None = None
    x11_active: bool | None = None
    x12_active: bool | None = None
    # The state as the wallbox sent it: also one this library does not know
    raw_state: str | None = None

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> Wallbox:
        meter = data.get("meter")
        error_code = data.get("errorCode")
        raw_state = data.get("state")
        return cls(
            serial_number=str(data.get("serialNumber") or ""),
            number=data.get("number"),
            model=data.get("model"),
            alias=data.get("alias"),
            firmware_version=data.get("firmwareVersion"),
            firmware_version_metering=data.get("firmwareVersionMetering"),
            firmware_version_safety=data.get("firmwareVersionSafety"),
            ip_address=data.get("ipAddress"),
            state=parse_state(raw_state),
            vehicle_plugged=data.get("vehiclePlugged"),
            session_active=data.get("sessionActive"),
            max_current_ma=data.get("maxCurrent"),
            max_phases=data.get("maxPhases"),
            phase_used=data.get("phaseUsed"),
            permanently_locked=data.get("permanentlyLocked"),
            reserved=data.get("reserved"),
            authorization_enabled=data.get("authorizationEnabled"),
            error_code=None if error_code is None else str(error_code),
            # an empty meter record is none: no reading is 0
            meter=Meter.from_api(meter) if meter and isinstance(meter, dict) else None,
            x2_active=data.get("x2active"),
            x11_active=data.get("x11active"),
            x12_active=data.get("x12active"),
            raw_state=raw_state if isinstance(raw_state, str) else None,
        )


def config_value(answer: Any, key: str) -> Any:
    """One value of a config answer, {"configs": [{"key": ..., "value": ...}]}."""
    pairs = answer.get("configs") if isinstance(answer, dict) else None
    return next(
        (
            pair.get("value")
            for pair in (pairs if isinstance(pairs, list) else [])
            if isinstance(pair, dict) and pair.get("key") == key
        ),
        None,
    )


def config_text(answer: Any, key: str) -> str | None:
    """A config value as text; None when it is missing, blank or no text."""
    value = config_value(answer, key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _int(value: Any) -> int | None:
    """A number the wallbox sends as a number or as text ("16000")."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


@dataclass(frozen=True)
class LoadManagement:
    """Load-management values parsed from /v2/configs/lmgmt. Currents in mA."""

    max_available_current_ma: int | None
    min_default_current_ma: int | None
    nominal_voltage_v: int | None = None

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> LoadManagement:
        return cls(
            max_available_current_ma=_int(config_value(data, "max_available_current")),
            min_default_current_ma=_int(config_value(data, "min_default_current")),
            nominal_voltage_v=_int(config_value(data, "nominal_voltage")),
        )


@dataclass(frozen=True)
class Session:
    """A charging session (v2Session). Energy in mWh, times in ms since the epoch."""

    id: int | None  # sessionSequenceId
    wallbox_serial_number: str | None
    status: str | None
    start_date_ms: int | None
    end_date_ms: int | None
    duration_ms: int | None
    starting_meter_value_mwh: int | None
    ending_meter_value_mwh: int | None
    energy_consumed_mwh: int | None
    token_id: str | None  # the RFID token it was started with
    termination_reason: str | None

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> Session:
        return cls(
            id=data.get("id"),
            wallbox_serial_number=data.get("wallboxSerialNumber"),
            status=data.get("status"),
            start_date_ms=data.get("startDate"),
            end_date_ms=data.get("endDate"),
            duration_ms=data.get("duration"),
            starting_meter_value_mwh=data.get("startingMeterValue"),
            ending_meter_value_mwh=data.get("endingMeterValue"),
            energy_consumed_mwh=data.get("energyConsumed"),
            token_id=data.get("tokenId"),
            termination_reason=data.get("terminationReason"),
        )


def network_macs(answer: Any) -> tuple[str, ...]:
    """The MAC addresses of the wallbox's network interfaces, in use or not.

    From the answer of /v2/configs/network, {"data": [{"macAddr": ...}, ...]}. The
    loopback has none (all zeros).
    """
    interfaces = answer.get("data") if isinstance(answer, dict) else None
    macs = (
        interface.get("macAddr")
        for interface in (interfaces if isinstance(interfaces, list) else [])
        if isinstance(interface, dict)
    )
    return tuple(
        mac.lower()
        for mac in macs
        if isinstance(mac, str)
        and re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", mac)
        and mac != "00:00:00:00:00:00"
    )


def model_name(product_key: str) -> str:
    """A product key as KEBA's catalogue describes the variant.

    "KC-P40-16EU0-C6S1AM00-LS1R1101BL0-BK00" reads
    "KeContact P40 Black (11kW-3phase | cable 6m | BLE-WLAN | RFID | MID)". Read by the
    table in KEBA's technical data, checked against the keys and descriptions in KEBA's
    product overviews. A part the key does not give is left out; a key of another family
    is returned as it is.
    """
    blocks = product_key.split("-")
    if len(blocks) < 4 or blocks[:2] != ["KC", "P40"]:
        return product_key
    # Each character is one position of KEBA's table: "C6S1AM00" is connector, cable,
    # phases, maximum current, RCD, meter, PLC; "LS1R1101BL0" is LAN, serial, I/O, RFID,
    # Bluetooth, WLAN, LTE, ...; "BK00" is the cover's colour and the customer's options
    current = re.match(r"(16|32)\D", blocks[2])
    amperes = current[1] if current else None
    body, radio, cover = (block.ljust(11) for block in (blocks + ["", ""])[3:6])
    phases = {"1": "1", "3": "3", "S": "3"}.get(body[2])  # S: three, switchable to one
    power = {
        ("16", "1"): "3.7",
        ("16", "3"): "11",
        ("32", "1"): "7.4",
        ("32", "3"): "22",
    }.get((amperes or "", phases or ""))
    plc = body[6] == "P"
    name = [
        # a 16 A wallbox with the PLC module is sold as a P40, a 32 A one without it too
        "KeContact P40 Pro" if amperes == "32" and plc else "KeContact P40",
        {"WH": "White", "BK": "Black"}.get(cover[:2]),
        "Dienstwagen" if cover[2:4] == "CC" else None,  # the company car edition
    ]
    if body[0] in "CPT" and body[1] in "46":
        connector: str | None = f"cable {body[1]}m"
    elif body[0] in "CPTN":
        connector = "cable"
    else:
        connector = "socket" if body[0] in "SR" else None
    features = [
        f"{power}kW-{phases}phase" if power else None,
        connector,
        "-".join(
            word
            for word, at in (("BLE", 4), ("WLAN", 5), ("LTE", 6))
            if radio[at] == "1"
        ),
        ("RFID-15118" if plc else "RFID") if radio[3] == "R" else None,
        {"M": "MID", "L": "MessEV"}.get(body[5]),  # the uncalibrated one is not named
    ]
    listed = " | ".join(part for part in features if part)
    return " ".join(part for part in name if part) + (f" ({listed})" if listed else "")


@dataclass(frozen=True)
class DeviceInfo:
    """What the wallbox says about itself."""

    serial_number: str
    model: str  # the product key, e.g. KC-P40-16EU0-C6S1AM00-LS1R1101BL0-BK00
    api_version: str | None  # of the REST API
    url: str  # of its web interface
    hw_version: str | None = None  # the product's revision
    mac_addresses: tuple[str, ...] = ()  # of its network interfaces

    @property
    def model_name(self) -> str:
        """The model as KEBA's catalogue describes it, see model_name()."""
        return model_name(self.model)
