"""Config flow for the Bambu MQTT Signing Proxy integration."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.helpers import selector

from .const import (
    CONF_SLICER_CERT,
    CONF_SLICER_CRL,
    CONF_SLICER_KEY,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)

MULTILINE_TEXT_SELECTOR = selector.TextSelector(
    selector.TextSelectorConfig(type=selector.TextSelectorType.TEXT, multiline=True)
)

# Only one instance of this integration is ever allowed.
UNIQUE_ID = "bambu_mqtt_proxy"


def _cert_schema(current: dict[str, Any] | None = None) -> vol.Schema:
    """Build the three-field certificate schema.

    When current values are supplied they are used as suggested_value so
    clearing a field saves as empty (matching the ha-bambulab behaviour).
    """
    current = current or {}

    def optional(key: str) -> vol.Optional:
        return vol.Optional(
            key,
            description={"suggested_value": current.get(key, "")},
        )

    return vol.Schema(
        {
            optional(CONF_SLICER_CERT): MULTILINE_TEXT_SELECTOR,
            optional(CONF_SLICER_KEY): MULTILINE_TEXT_SELECTOR,
            optional(CONF_SLICER_CRL): MULTILINE_TEXT_SELECTOR,
        },
        extra=vol.ALLOW_EXTRA,
    )


def _validate_material(user_input: dict[str, Any]) -> dict[str, str]:
    """Validate that at least cert + key material is present."""
    cert = user_input.get(CONF_SLICER_CERT, "")
    key = user_input.get(CONF_SLICER_KEY, "")
    if not cert and not key:
        return {"base": "missing_material"}
    return {}


class BambuMqttProxyOptionsFlow(OptionsFlow):
    """Allow supplying fresh certificates for the existing entry."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage the certificates."""
        errors: dict[str, str] = {}

        if user_input is not None:
            errors = _validate_material(user_input)
            if not errors:
                data = {
                    CONF_SLICER_CERT: user_input.get(CONF_SLICER_CERT, ""),
                    CONF_SLICER_KEY: user_input.get(CONF_SLICER_KEY, ""),
                    CONF_SLICER_CRL: user_input.get(CONF_SLICER_CRL, ""),
                }
                self.hass.config_entries.async_update_entry(
                    self.config_entry, data=data
                )
                # Reload so the service handler picks up the fresh material.
                await self.hass.config_entries.async_reload(
                    self.config_entry.entry_id
                )
                return self.async_create_entry(title="", data={})

        return self.async_show_form(
            step_id="init",
            data_schema=_cert_schema(self.config_entry.data),
            errors=errors,
        )


class BambuMqttProxyConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for the Bambu MQTT Signing Proxy."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Return the options flow handler."""
        return BambuMqttProxyOptionsFlow()

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle the initial step: collect the three certificate strings.

        Only one instance is allowed. If one already exists, try to open
        its options flow instead; otherwise abort with an error.
        """
        await self.async_set_unique_id(UNIQUE_ID)

        # Single instance: if one already exists, open its options flow
        # instead of allowing a second entry to be created.
        existing = self._async_current_entries()
        if existing:
            entry = existing[0]
            try:
                await self.hass.config_entries.async_start_options_flow(entry)
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning(
                    "Could not start options flow for existing entry: %s", err
                )
                return self.async_abort(reason="single_instance_allowed")
            return self.async_abort(reason="options_flow_opened")

        errors: dict[str, str] = {}

        if user_input is not None:
            errors = _validate_material(user_input)
            if not errors:
                return self.async_create_entry(
                    title="Bambu MQTT Signing Proxy",
                    data={
                        CONF_SLICER_CERT: user_input.get(CONF_SLICER_CERT, ""),
                        CONF_SLICER_KEY: user_input.get(CONF_SLICER_KEY, ""),
                        CONF_SLICER_CRL: user_input.get(CONF_SLICER_CRL, ""),
                    },
                )

        return self.async_show_form(
            step_id="user",
            data_schema=_cert_schema(),
            errors=errors,
        )