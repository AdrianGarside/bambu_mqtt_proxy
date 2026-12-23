"""Support for the Bambu MQTT Signing Proxy integration.

Exposes a service that other integrations can call with a JSON string.
The service returns the rewritten payload: signing information is added
and signing-required flags are stripped. On get_version requests the
app-cert registration command is sent directly to the printer via the
bambu_lab send_json service before the original request.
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
    ATTR_TO_PRINTER,
    ATTR_PAYLOAD,
    ATTR_SERIAL,
    CONF_SLICER_CERT,
    CONF_SLICER_CRL,
    CONF_SLICER_KEY,
    DATA_DEVICE_CERTS,
    DATA_REWRITE_SYNC,
    DOMAIN,
    SERVICE_REWRITE_JSON,
    SERVICE_SEND_JSON,
)
from .device_cert import device_public_key_from_pem, extract_device_cert_pem
from .signing import _build_app_cert_install, _is_get_version, rewrite_payloads

LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = []

SERVICE_REWRITE_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_PAYLOAD): cv.string,
        vol.Required(ATTR_SERIAL): cv.string,
        vol.Optional(ATTR_TO_PRINTER, default=True): cv.boolean,
    }
)

def rewrite_payload_sync(
    hass: HomeAssistant,
    entry_data: dict[str, Any],
    payload_str: str,
    serial: str,
    to_printer: bool,
) -> ServiceResponse:
    """Rewrite one payload: the decision to modify it or not.

    Returns {"payloads": [{"kind": ..., "payload": ..., "to_printer":
    ...}]} with a single entry: kind is "modified" (the rewritten
    payload continues the chain) or "unchanged" (no payload key; the
    original was not modified). Raises when processing fails (the
    caller catches and keeps the original payload).
    """
    cert = entry_data.get(CONF_SLICER_CERT, "")
    key = entry_data.get(CONF_SLICER_KEY, "")
    crl = entry_data.get(CONF_SLICER_CRL, "")
    domain_data = hass.data.setdefault(DOMAIN, {})
    certs = domain_data.setdefault(DATA_DEVICE_CERTS, {})
    device_cert_pem = certs.get(serial)

    # Missing signing material is an error: log it to HA and raise.
    if not cert and not key:
        message = "No slicer certificate or key configured; cannot sign"
        LOGGER.error(message)
        raise RuntimeError(message)

    payload: dict[str, Any] = json.loads(payload_str)

    # Capture the printer's device certificate from app_cert_install
    # reports, keyed by printer serial (the report arrives from the
    # printer while the commands needing the cert go to it, so the key
    # must not include the call direction).
    cert_pem = extract_device_cert_pem(payload)
    if cert_pem is not None:
        try:
            device_public_key_from_pem(cert_pem)  # parse check before storing
        except Exception as err:  # noqa: BLE001
            LOGGER.error("app_cert_install report has an unusable printer_cert: %s", err)
        else:
            device_cert_pem = cert_pem
            certs[serial] = cert_pem
            LOGGER.info(f"GOT {serial} CERT OF {cert_pem}")

    answers = rewrite_payloads(
        payload,
        slicer_cert=cert,
        slicer_key=key,
        slicer_crl=crl,
        device_cert_pem=device_cert_pem,
        to_printer=to_printer,
    )

    # Serialize to a list: service responses cross the event loop via
    # JSON-ish transport, and consumers check isinstance(answers, list).
    return {
        "payloads": [dict(a) for a in answers] if answers is not None else None
    }


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up the integration from YAML (no-op, config flow is used)."""
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up Bambu MQTT Signing Proxy from a config entry."""
    hass.data.setdefault(DOMAIN, {})
    hass.data[DOMAIN][entry.entry_id] = entry.data

    async def handle_rewrite_json(call: ServiceCall) -> ServiceResponse:
        """Handle the rewrite_json service call.

        Returns {"payloads": [{"kind": ..., "payload": ..., "to_printer":
        ...}]} with a single entry: kind is "modified" (the rewritten
        payload continues the chain) or "unchanged" (no payload key).
        Processing errors raise; the caller catches and keeps the
        original payload unchanged.

        On get_version requests the app-cert registration command is
        sent here, on the event loop, via the bambu_lab send_json
        service. The rewrite itself runs in a worker thread: cert/key
        parsing and RSA signing must never hold the event loop, which
        time-boxed callers (MQTT threads awaiting responses) depend on.
        """
        serial = call.data[ATTR_SERIAL]
        if _is_get_version(json.loads(call.data[ATTR_PAYLOAD])):
            install = _build_app_cert_install(
                entry.data.get(CONF_SLICER_CERT, ""),
                entry.data.get(CONF_SLICER_CRL, ""),
            )
            if install is not None:
                await hass.services.async_call(
                    "bambu_lab",
                    SERVICE_SEND_JSON,
                    {ATTR_SERIAL: serial, ATTR_PAYLOAD: json.dumps(install)},
                    blocking=True,
                    return_response=True,
                )
        return await hass.async_add_executor_job(
            rewrite_payload_sync,
            hass,
            entry.data,
            call.data[ATTR_PAYLOAD],
            serial,
            call.data.get(ATTR_TO_PRINTER, True),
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
    hass.data[DOMAIN][DATA_REWRITE_SYNC] = (
        lambda payload_str, serial, to_printer: rewrite_payload_sync(
            hass, entry.data, payload_str, serial, to_printer
        )
    )

    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    hass.data[DOMAIN].pop(DATA_REWRITE_SYNC, None)
    hass.data[DOMAIN].pop(entry.entry_id, None)
    return True