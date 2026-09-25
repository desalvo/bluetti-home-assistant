from homeassistant.components.text import TextEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import BluettiConfigEntry
from .const import DOMAIN
from .models import BluettiData, BluettiDevice


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: BluettiConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> bool:
    """Set up BLUETTI Time Settings range entities."""

    entry_data = hass.data[DOMAIN].get(config_entry.entry_id)
    if entry_data is None:
        return False

    bluetti_devices: BluettiData = entry_data["bluettiDevices"]

    entities = []
    for device in bluetti_devices.devices:
        if not device.iot_time_settings_supported():
            continue
        for slot in range(1, 7):
            entities.append(BluettiTimeSettingRange(device, slot))

    if entities:
        async_add_entities(entities)

    return True


class BluettiTimeSettingRange(TextEntity):
    """One editable Start-End interval for a Time Settings slot."""

    should_poll = False

    def __init__(self, device: BluettiDevice, slot: int):
        self._device = device
        self._slot = slot
        self._attr_unique_id = (
            f"{device.device_id}_IotTimeSetting{slot}Range"
        )
        self._attr_name = f"{device.name} Time Setting {slot}"
        self._attr_icon = "mdi:clock-outline"
        self._attr_native_min = 11
        self._attr_native_max = 13
        self._attr_pattern = (
            r"^(?:[01]\d|2[0-3]):[0-5]\d\s*-\s*"
            r"(?:[01]\d|2[0-3]):[0-5]\d$"
        )
        self._attr_device_info = {
            "identifiers": {(DOMAIN, device.device_id)},
            "name": device.name,
            "manufacturer": device.manufacturer,
            "model": device.model,
        }

    @property
    def available(self) -> bool:
        return self._device.iot_time_settings_available()

    @property
    def native_value(self) -> str | None:
        return self._device.iot_time_setting_range(self._slot)

    async def async_set_value(self, value: str) -> None:
        await self._device.set_iot_time_setting_range(
            self._slot, value
        )

    async def async_added_to_hass(self):
        self._device.register_callback(self.async_write_ha_state)

    async def async_will_remove_from_hass(self):
        self._device.remove_callback(self.async_write_ha_state)
