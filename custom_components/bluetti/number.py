from homeassistant.components.number import NumberEntity
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from . import BluettiConfigEntry
from .const import DOMAIN
from .models import BluettiData, BluettiDevice, BluettiState


async def async_setup_entry(
    hass: HomeAssistant,
    config_entry: BluettiConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> bool:
    """Set up BLUETTI numeric controls."""

    entry_data = hass.data[DOMAIN].get(config_entry.entry_id)
    if entry_data is None:
        return False

    bluetti_devices: BluettiData = entry_data["bluettiDevices"]
    entities = []

    for device in bluetti_devices.devices:
        for state in device.states:
            if (
                state.fn_type == "NUMBER"
                and state.fn_code == "IotGridMaxCurrent"
                and device.iot_entity_supported(state.fn_code)
            ):
                entities.append(BluettiGridMaxCurrentNumber(device, state))

    if entities:
        async_add_entities(entities)

    return True


class BluettiGridMaxCurrentNumber(NumberEntity):
    """Maximum grid input current exposed by discovered IoT capability."""

    should_poll = False

    def __init__(self, device: BluettiDevice, state: BluettiState):
        self._device = device
        self._state_obj = state
        self._attr_unique_id = f"{device.device_id}_{state.fn_code}"
        self._attr_name = f"{device.name} {state.fn_name}"
        capability = device._iot_client.get_control_capability(
            device, "grid_max_current"
        )
        self._attr_native_min_value = int(capability.get("min", 1))
        self._attr_native_max_value = int(capability.get("max", 10))
        self._attr_native_step = 1
        self._attr_native_unit_of_measurement = "A"
        self._attr_device_info = {
            "identifiers": {(DOMAIN, device.device_id)},
            "name": device.name,
            "manufacturer": device.manufacturer,
            "model": device.model,
        }

    @property
    def available(self) -> bool:
        return self._device.iot_available and self._state_obj.fn_value is not None

    @property
    def native_value(self) -> float | None:
        if self._state_obj.fn_value is None:
            return None
        try:
            return float(self._state_obj.fn_value)
        except (TypeError, ValueError):
            return None

    async def async_set_native_value(self, value: float) -> None:
        current = float(value)
        minimum = float(self._attr_native_min_value)
        maximum = float(self._attr_native_max_value)
        if current < minimum or current > maximum:
            raise ValueError(
                "Max. Grid Input Current must be between "
                f"{minimum:g} A and {maximum:g} A"
            )
        await self._device.set_iot_control(
            "grid_max_current",
            current,
        )

    async def async_added_to_hass(self):
        self._device.register_callback(self.async_write_ha_state)

    async def async_will_remove_from_hass(self):
        self._device.remove_callback(self.async_write_ha_state)
