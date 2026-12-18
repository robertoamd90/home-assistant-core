"""Test the BTHome replay protection."""

from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESCCM
import pytest
from pytest_homeassistant.common import MockConfigEntry, async_capture_events
from pytest_homeassistant.components.bluetooth import inject_bluetooth_service_info

from homeassistant.components.bthome.const import (
    BTHOME_BLE_EVENT,
    CONF_BINDKEY,
    CONF_REPLAY_PROTECTION,
    DOMAIN,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

from . import make_bthome_v2_adv

ADDRESS = "A4:C1:38:8D:18:B2"
BINDKEY = "231d39c1d7cc1ab1aee224cd096db932"


async def _setup_entry(hass: HomeAssistant, options: dict[str, Any]) -> MockConfigEntry:
    """Set up a config entry of an encrypted device."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=ADDRESS,
        data={CONF_BINDKEY: BINDKEY},
        options=options,
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def _set_replay_protection(
    hass: HomeAssistant, entry: MockConfigEntry, enabled: bool
) -> None:
    """Change the option with the options flow."""
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_REPLAY_PROTECTION: enabled}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert entry.options == {CONF_REPLAY_PROTECTION: enabled}


async def _press(hass: HomeAssistant, counter: int) -> None:
    """Send an encrypted button press."""
    counter_bytes = counter.to_bytes(4, "little")
    nonce = bytes.fromhex(ADDRESS.replace(":", "")) + b"\xd2\xfc\x45" + counter_bytes
    encrypted = AESCCM(bytes.fromhex(BINDKEY), tag_length=4).encrypt(
        nonce, b"\x3a\x01", None
    )
    inject_bluetooth_service_info(
        hass,
        make_bthome_v2_adv(
            ADDRESS, b"\x45" + encrypted[:-4] + counter_bytes + encrypted[-4:]
        ),
    )
    await hass.async_block_till_done()


@pytest.mark.parametrize(
    ("data", "supported"),
    [
        pytest.param({}, False, id="not encrypted"),
        pytest.param({CONF_BINDKEY: BINDKEY}, True, id="encrypted"),
    ],
)
async def test_options_only_if_encrypted(
    hass: HomeAssistant, data: dict[str, str], supported: bool
) -> None:
    """Test only encrypted devices have options."""
    entry = MockConfigEntry(domain=DOMAIN, unique_id=ADDRESS, data=data)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)

    assert entry.supports_options is supported


async def test_replay_protection_option(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """Test turning the replay protection on and off."""
    entry = await _setup_entry(hass, {})
    storage_key = f"{DOMAIN}.counter.{entry.entry_id}"
    events = async_capture_events(hass, BTHOME_BLE_EVENT)
    await _press(hass, 5000)
    await _press(hass, 50)
    await _press(hass, 5001)
    assert len(events) == 3
    assert storage_key not in hass_storage

    await _set_replay_protection(hass, entry, True)
    # Protected at once from the packets received before turning it on
    await _press(hass, 50)
    await _press(hass, 3000)
    assert len(events) == 3
    await _press(hass, 5002)
    assert len(events) == 4
    assert hass_storage[storage_key]["data"] == {"counter": 5002}

    await _set_replay_protection(hass, entry, False)
    # The device restarted its counter
    await _press(hass, 1)
    assert len(events) == 5
    await _set_replay_protection(hass, entry, True)
    await _press(hass, 2)
    assert len(events) == 6

    assert storage_key in hass_storage
    await hass.config_entries.async_remove(entry.entry_id)
    assert storage_key not in hass_storage


@pytest.mark.parametrize("counter", [50, 3000, 5000])
async def test_replay_after_restart(
    hass: HomeAssistant, hass_storage: dict[str, Any], counter: int
) -> None:
    """Test the first packet after a restart is refused if its counter is old."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=ADDRESS,
        data={CONF_BINDKEY: BINDKEY},
        options={CONF_REPLAY_PROTECTION: True},
    )
    storage_key = f"{DOMAIN}.counter.{entry.entry_id}"
    hass_storage[storage_key] = {
        "version": 1,
        "minor_version": 1,
        "key": storage_key,
        "data": {"counter": 5000},
    }
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    events = async_capture_events(hass, BTHOME_BLE_EVENT)

    await _press(hass, counter)
    assert events == []
    # An old packet doesn't mean that the bindkey is wrong
    assert hass.config_entries.flow.async_progress_by_handler(DOMAIN) == []

    await _press(hass, 5001)
    assert len(events) == 1


async def test_counter_kept_after_reload(hass: HomeAssistant) -> None:
    """Test a reload doesn't accept old packets."""
    entry = await _setup_entry(hass, {CONF_REPLAY_PROTECTION: True})
    events = async_capture_events(hass, BTHOME_BLE_EVENT)
    await _press(hass, 5000)
    assert len(events) == 1

    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    await _press(hass, 3000)
    assert len(events) == 1
    await _press(hass, 5001)
    assert len(events) == 2
