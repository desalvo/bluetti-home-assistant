"""Copyright (C) 2025 BLUETTI Corporation."""

from homeassistant.components.application_credentials import ClientCredential, async_import_client_credential
from homeassistant import config_entries
from homeassistant.helpers import selector
import voluptuous as vol
from .const import DOMAIN
from .oauth import OAuth2FlowHandler
from .api.bluetti import APPLICATION_PROFILE


class BluettiConfigFlow(OAuth2FlowHandler, domain=DOMAIN):
    """BLUETTI Custom Integration config flow."""

    async def async_step_user(self, user_input=None):
        """Handle the initial step."""
        # 在配置流开始时导入默认的客户端凭据
        await APPLICATION_PROFILE.load_config(self.hass)
        await async_import_client_credential(
            self.hass,
            DOMAIN,
            ClientCredential(APPLICATION_PROFILE.config["oauth"]["client-id"],
                             APPLICATION_PROFILE.config["oauth"]["client-secret"]),
        )
        return await super().async_step_user(user_input)

    @staticmethod
    def async_get_options_flow(config_entry):
        """Expose optional Android-compatible IoT MQTT credentials."""
        return BluettiOptionsFlow(config_entry)


class BluettiOptionsFlow(config_entries.OptionsFlow):
    """Options for the experimental BLUETTI IoT MQTT transport."""

    def __init__(self, config_entry):
        self._config_entry = config_entry

    async def async_step_init(self, user_input=None):
        current = dict(self._config_entry.options)
        if user_input is not None:
            updated = dict(current)
            updated.update(user_input)
            if not user_input.get("iot_password"):
                if current.get("iot_password"):
                    updated["iot_password"] = current["iot_password"]
                else:
                    updated.pop("iot_password", None)
            return self.async_create_entry(title="", data=updated)

        schema = vol.Schema({
            vol.Optional("iot_username", default=current.get("iot_username", "")): str,
            vol.Optional("iot_password"): selector.TextSelector(
                selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD)
            ),
            vol.Optional("iot_phone_country", default=current.get("iot_phone_country", "")): str,
            vol.Optional("iot_country", default=current.get("iot_country", "")): str,
        })
        return self.async_show_form(step_id="init", data_schema=schema)
