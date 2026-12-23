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
    DATA_DEVICE_CERT_PEM,
    DATA_REWRITE_SYNC,
    DOMAIN,
    SERVICE_REWRITE_JSON,
)
from .device_cert import device_public_key_from_pem, extract_device_cert_pem
from .signing import rewrite_payload

LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = []

SERVICE_REWRITE_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_PAYLOAD): cv.string,
        vol.Optional(ATTR_IS_TO_PRINTER, default=True): cv.boolean,
    }
)


def rewrite_payload_sync(
    hass: HomeAssistant,
    entry_data: dict[str, Any],
    payload_str: str,
    is_to_printer: bool,
) -> ServiceResponse:
    """Perform the rewrite for one service call.

    Returns {"payload": <json string>} on success, or {"payload": None}
    when the payload could not be processed.
    """
    cert = entry_data.get(CONF_SLICER_CERT, "")
    key = entry_data.get(CONF_SLICER_KEY, "")
    crl = entry_data.get(CONF_SLICER_CRL, "")
    domain_data = hass.data.get(DOMAIN, {})
    device_cert_pem = domain_data.get(DATA_DEVICE_CERT_PEM)

    # Missing signing material is an error: no result to return.
    if not cert and not key:
        LOGGER.error("No slicer certificate or key configured; cannot sign")
        return {"payload": None}

    try:
        payload: dict[str, Any] = json.loads(payload_str)
    except Exception as err:  # noqa: BLE001
        LOGGER.error("Failed to rewrite payload: %s %s", type(err), err)
        return {"payload": None}

    # Capture the printer's device certificate from app_cert_install
    # reports so subsequent command payloads can encrypt param/url.
    cert_pem = extract_device_cert_pem(payload)
    if cert_pem is not None:
        try:
            device_public_key_from_pem(cert_pem)  # parse check before storing
        except Exception as err:  # noqa: BLE001
            LOGGER.error("app_cert_install report has an unusable printer_cert: %s", err)
        else:
            #LOGGER.info(f"GOT DEVICE CERT: {cert_pem}")
            device_cert_pem = cert_pem
            domain_data[DATA_DEVICE_CERT_PEM] = cert_pem

    if device_cert_pem is None:
        LOGGER.info(
            "No printer device cert captured yet (waiting for an "
            "app_cert_install report); command arguments will not be encrypted"
        )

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

    # Signed payloads are returned as a literal wire string whose "print"
    # section must match the signed bytes exactly; never re-serialize.
    if isinstance(result, str):
        return {"payload": result}

    return {"payload": json.dumps(result)}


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

        The work runs in a worker thread: cert/key parsing and RSA
        signing must never hold the event loop, which time-boxed callers
        (MQTT threads awaiting responses) depend on.
        """
        return await hass.async_add_executor_job(
            rewrite_payload_sync,
            hass,
            entry.data,
            call.data[ATTR_PAYLOAD],
            call.data.get(ATTR_IS_TO_PRINTER, True),
        )

    hass.services.async_register(
        DOMAIN,
        SERVICE_REWRITE_JSON,
        handle_rewrite_json,
        schema=SERVICE_REWRITE_SCHEMA,
        supports_response=SupportsResponse.ONLY,
    )

    # Direct callable for consumers already running on the event loop
    # thread: a service call from there would deadlock (the caller blocks
    # the loop while waiting for a coroutine that must run on it).
    hass.data[DOMAIN][DATA_REWRITE_SYNC] = lambda payload_str, is_to_printer: (
        rewrite_payload_sync(hass, entry.data, payload_str, is_to_printer)
    )

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    hass.data[DOMAIN].pop(DATA_REWRITE_SYNC, None)
    hass.data[DOMAIN].pop(entry.entry_id, None)
    return True