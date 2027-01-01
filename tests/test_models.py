"""Tests for models and enums."""

import json
from pathlib import Path
from typing import Any

import pytest

from keba_kecontact_p40 import LoadManagement, Session, Wallbox, WallboxState
from keba_kecontact_p40.models import model_name, network_macs, parse_state

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> dict[str, Any]:
    """Read a JSON fixture file by name."""
    return json.loads((FIXTURES / name).read_text())


def test_known_state() -> None:
    assert parse_state("CHARGING") is WallboxState.CHARGING


def test_unknown_state_is_none() -> None:
    assert parse_state("SOMETHING_NEW") is None


def test_missing_state_is_none() -> None:
    assert parse_state(None) is None


def test_wallbox_state_is_string() -> None:
    assert WallboxState.CHARGING == "CHARGING"
    assert f"{WallboxState.IDLE}" == "IDLE"


@pytest.mark.parametrize("member", list(WallboxState))
def test_every_state_round_trips(member: WallboxState) -> None:
    assert parse_state(member.value) is member


def test_wallbox_from_api() -> None:
    wb = Wallbox.from_api(_load("wallbox.json"))
    assert wb.serial_number == "21900042"
    assert wb.model == "P40 Pro"
    assert wb.firmware_version == "1.2.3"
    assert wb.state is WallboxState.CHARGING
    assert wb.vehicle_plugged is True
    assert wb.max_phases == 3
    assert wb.meter is not None
    assert wb.meter.energy_mwh == 1706672700
    assert wb.meter.power_mw == 11040000
    assert wb.meter.current_offered_ma == 16000
    assert wb.meter.temperature_centi_c == 2416
    assert len(wb.meter.lines) == 3
    assert wb.meter.lines[0].voltage_v == 230


def test_wallbox_without_meter() -> None:
    wb = Wallbox.from_api({"serialNumber": "S1", "state": "IDLE", "maxPhases": 1})
    assert wb.serial_number == "S1"
    assert wb.meter is None
    assert wb.max_phases == 1


def test_loadmanagement_from_api() -> None:
    lm = LoadManagement.from_api(_load("lmgmt.json"))
    assert lm.max_available_current_ma == 32000
    assert lm.min_default_current_ma == 6000


def test_wallbox_with_an_empty_meter_has_no_readings() -> None:
    wb = Wallbox.from_api({"serialNumber": "S1", "meter": {}})
    assert wb.meter is None  # no reading is 0


def test_wallbox_meter_without_lines() -> None:
    wb = Wallbox.from_api({"serialNumber": "S1", "meter": {"lines": None}})
    assert wb.meter is not None
    assert wb.meter.lines == ()
    assert wb.meter.energy_mwh is None


def test_what_is_no_reading_is_left_out() -> None:
    line = {"socketPhase": "L1", "current": 16000, "voltage": 230}
    wb = Wallbox.from_api({"serialNumber": "S1", "meter": {"lines": [None, line]}})
    assert wb.meter is not None
    assert [entry.phase for entry in wb.meter.lines] == ["L1"]
    assert Wallbox.from_api({"serialNumber": "S1", "meter": "broken"}).meter is None
    wb = Wallbox.from_api({"serialNumber": "S1", "meter": {"lines": 3}})
    assert wb.meter is not None and wb.meter.lines == ()


def test_what_the_wallbox_leaves_out_is_unknown() -> None:
    wb = Wallbox.from_api({"serialNumber": "S1"})
    # not "off", not an empty text, and not three phases: a power is reckoned from it
    assert (wb.vehicle_plugged, wb.session_active, wb.x11_active) == (None,) * 3
    assert (wb.phase_used, wb.model, wb.max_phases) == (None,) * 3


def test_wallbox_is_built_as_in_0_1_0() -> None:
    """raw_state came after the fields that 0.1.0 had, with a default."""
    wb = Wallbox(
        "S1",
        1,
        None,
        None,
        None,
        None,
        None,
        None,
        WallboxState.IDLE,
        True,
        False,
        16000,
        3,
        None,
        False,
        False,
        True,
        None,
        None,
    )
    assert (wb.state, wb.vehicle_plugged, wb.raw_state) == ("IDLE", True, None)


def test_loadmanagement_reads_numbers_sent_as_text() -> None:
    """A wallbox answers {"key": "max_available_current", "value": "16000"}."""
    lm = LoadManagement.from_api(
        {
            "configs": [
                {"key": "max_available_current", "value": "16000"},
                {"key": "min_default_current", "value": "no number"},
                {"key": "nominal_voltage", "value": 230},
                "not a pair",
            ]
        }
    )
    assert lm.max_available_current_ma == 16000
    assert lm.min_default_current_ma is None
    assert lm.nominal_voltage_v == 230


def test_session_from_api() -> None:
    session = Session.from_api(
        {
            "id": 7,
            "wallboxSerialNumber": "21900042",
            "status": "CLOSED",
            "startDate": 1798761600000,
            "endDate": 1798765200000,
            "duration": 3600000,
            "startingMeterValue": 1000000,
            "endingMeterValue": 12000000,
            "energyConsumed": 11000000,
            "tokenId": "04AB",
            "terminationReason": "EV_DISCONNECTED",
        }
    )
    assert session.id == 7
    assert session.status == "CLOSED"
    assert session.end_date_ms == 1798765200000
    assert session.energy_consumed_mwh == 11000000
    assert session.termination_reason == "EV_DISCONNECTED"
    still_open = Session.from_api({"id": 8, "status": "PWM_CHARGING"})
    assert (still_open.id, still_open.end_date_ms) == (8, None)
    empty = Session.from_api({})  # not session 0 with 0 Wh
    assert (empty.id, empty.energy_consumed_mwh, empty.start_date_ms) == (None,) * 3


def test_network_macs() -> None:
    answer = {
        "data": [
            {"name": "eth0", "macAddr": "00:60:B5:00:00:01"},
            {"name": "lo", "macAddr": "00:00:00:00:00:00"},
            {"name": "wlan0", "macAddr": "no address"},
            {"name": "wlan1"},
            "not an interface",
        ]
    }
    assert network_macs(answer) == ("00:60:b5:00:00:01",)
    assert network_macs(None) == ()
    assert network_macs({"data": "none"}) == ()


@pytest.mark.parametrize(
    ("key", "name"),
    [
        # the keys and descriptions of KEBA's product overview
        (
            "KC-P40-16EU0-C6S1AM00-LS1R1101BL0-BK00",
            "KeContact P40 Black (11kW-3phase | cable 6m | BLE-WLAN | RFID | MID)",
        ),
        (
            "KC-P40-16EU0-C6S1AE00-LS1R1100BL0-WH00",
            "KeContact P40 White (11kW-3phase | cable 6m | BLE-WLAN | RFID)",
        ),
        (
            "KC-P40-32EU0-C6S3AMP0-LS1R1111BL0-BK00",
            "KeContact P40 Pro Black"
            " (22kW-3phase | cable 6m | BLE-WLAN-LTE | RFID-15118 | MID)",
        ),
        (
            "KC-P40-32EU0-C6S3ALP0-LS1R1101BL0-WH00",
            "KeContact P40 Pro White"
            " (22kW-3phase | cable 6m | BLE-WLAN | RFID-15118 | MessEV)",
        ),
        # 32 A without the PLC module is sold as a P40, 16 A with it too
        (
            "KC-P40-32EU0-C613AE00-LS1R1100BL0-BK00",
            "KeContact P40 Black (7.4kW-1phase | cable 6m | BLE-WLAN | RFID)",
        ),
        (
            "KC-P40-16EU0-C6S1AMP0-LS1R1101BL0-BK00",
            "KeContact P40 Black"
            " (11kW-3phase | cable 6m | BLE-WLAN | RFID-15118 | MID)",
        ),
        (
            "KC-P40-16EU0-S0S1AE00-LS1R1100BL0-WH00",
            "KeContact P40 White (11kW-3phase | socket | BLE-WLAN | RFID)",
        ),
        (
            "KC-P40-16EU0-C6S1AM00-LS1R1101BL0-WHCC",
            "KeContact P40 White Dienstwagen"
            " (11kW-3phase | cable 6m | BLE-WLAN | RFID | MID)",
        ),
        # a part the key does not give is left out
        (
            "KC-P40-16EU0-C6S1AM00-LS1R1101BL0-CL00",
            "KeContact P40 (11kW-3phase | cable 6m | BLE-WLAN | RFID | MID)",
        ),
        ("KC-P40-16EU0-C6S1AM00", "KeContact P40 (11kW-3phase | cable 6m | MID)"),
        ("KC-P40-16EU0-C", "KeContact P40 (cable)"),
        ("KC-P40-16EU0-", "KeContact P40"),
        # as shops list them
        (
            "KC-P40-32EU0-C613AMP0-LS1R1111BL0-BK00",
            "KeContact P40 Pro Black"
            " (7.4kW-1phase | cable 6m | BLE-WLAN-LTE | RFID-15118 | MID)",
        ),
        (
            "KC-P40-16EU0-S0S3AEP0-LS1R1101BL0-WH00",
            "KeContact P40 White (11kW-3phase | socket | BLE-WLAN | RFID-15118)",
        ),
        (
            "KC-P40-32EU0-S0S3ALP0-LS1R1111BL0-BK00",
            "KeContact P40 Pro Black"
            " (22kW-3phase | socket | BLE-WLAN-LTE | RFID-15118 | MessEV)",
        ),
        # the company car edition: three phases without switching, no touch button
        (
            "KC-P40-16EU0-C631ALP0-LS1R11010L0-WHCC",
            "KeContact P40 White Dienstwagen"
            " (11kW-3phase | cable 6m | BLE-WLAN | RFID-15118 | MessEV)",
        ),
        # the key of KEBA's Modbus guide: a colour code the overviews do not name
        (
            "KC-P40-32EU0-C633ALP0-LS1R1111BL0-CL00",
            "KeContact P40 Pro"
            " (22kW-3phase | cable 6m | BLE-WLAN-LTE | RFID-15118 | MessEV)",
        ),
        # cut short, or with values KEBA's table does not name: what is there is read
        ("KC-P40-32EU0-R0", "KeContact P40 (socket)"),
        ("KC-P40-16EU0-N0S1", "KeContact P40 (11kW-3phase | cable)"),  # none attached
        ("KC-P40-20EU0-X9X3AXP0-0000000-ZZ", "KeContact P40"),
        ("KC-P30-16EU0-C6", "KC-P30-16EU0-C6"),
        # not a key of this family: as it is
        ("KC-P40-16EU0", "KC-P40-16EU0"),
        (
            "KC-P30-16EU0-C6S1AM00-LS1R1101BL0-BK00",
            "KC-P30-16EU0-C6S1AM00-LS1R1101BL0-BK00",
        ),
        ("KEBA P40", "KEBA P40"),
        ("", ""),
    ],
)
def test_model_name(key: str, name: str) -> None:
    assert model_name(key) == name
