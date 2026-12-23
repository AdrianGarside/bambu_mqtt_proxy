"""Support for the Bambu MQTT Signing Proxy integration.

Exposes a service that other integrations can call with a JSON string.
The service returns a modified version of that JSON: signing information
is added, signing-required flags are stripped, and on get_version requests
the app-cert registration command is injected.
"""

from __future__ import annotations

import json
import logging
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import (
    HomeAssistant,
    ServiceResponse,
    ServiceCall,
    SupportsResponse,
)
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.typing import ConfigType

from .const import (
    ATTR_IS_TO_PRINTER,
    ATTR_PAYLOAD,
    CONF_SLICER_CERT,
    CONF_SLICER_CRL,
    CONF_SLICER_KEY,
    DOMAIN,
    SERVICE_REWRITE_JSON,
)
from .signing import rewrite_payload

LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = []

SERVICE_REWRITE_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_PAYLOAD): cv.string,
        vol.Optional(ATTR_IS_TO_PRINTER, default=True): cv.boolean,
    }
)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up the integration from YAML (no-op, config flow is used)."""
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Bambu MQTT Signing Proxy from a config entry."""
    hass.data.setdefault(DOMAIN, {})
    hass.data[DOMAIN][entry.entry_id] = entry.data

    async def handle_rewrite_json(call: ServiceCall) -> ServiceResponse:
        """Handle the rewrite_json service call.

        Returns the rewritten payload as a JSON string, or None if the
        input could not be processed (bad JSON, missing signing material,
        etc.). is_to_printer indicates whether the payload is being sent
        to the printer (sign commands) or received from it.
        """
        payload_str: str = call.data[ATTR_PAYLOAD]
        is_to_printer: bool = call.data.get(ATTR_IS_TO_PRINTER, True)

        # Gather signing material from the first (only) config entry.
        cert = entry.data.get(CONF_SLICER_CERT, "")
        key = entry.data.get(CONF_SLICER_KEY, "")
        crl = entry.data.get(CONF_SLICER_CRL, "")

        # Optionally use a stored printer device cert for argument encryption.
        device_cert_pem = hass.data.get(DOMAIN, {}).get("device_cert_pem")

        # Missing signing material is an error: no result to return.
        if not cert and not key:
            LOGGER.error("No slicer certificate or key configured; cannot sign")
            return {"payload": None}

        try:
            payload: dict[str, Any] = json.loads(payload_str)
        except Exception as err:  # noqa: BLE001
            LOGGER.error("Failed to rewrite payload: %s %s", type(err), err)
            return {"payload": None}

        result = rewrite_payload(
            payload,
            slicer_cert=cert,
            slicer_key=key,
            slicer_crl=crl,
            device_cert_pem=device_cert_pem,
            is_to_printer=is_to_printer,
        )
        if result is None:
            return {"payload": None}

        return {"payload": json.dumps(result)}

    hass.services.async_register(
        DOMAIN,
        SERVICE_REWRITE_JSON,
        handle_rewrite_json,
        schema=SERVICE_REWRITE_SCHEMA,
        supports_response=SupportsResponse.ONLY,
    )

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    hass.data[DOMAIN].pop(entry.entry_id, None)
    return True