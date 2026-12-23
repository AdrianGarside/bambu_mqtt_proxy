"""Constants for the Bambu MQTT Signing Proxy integration."""

from __future__ import annotations

DOMAIN = "bambu_mqtt_proxy"

# Config entry / options keys
CONF_SLICER_CERT = "slicer_cert"
CONF_SLICER_KEY = "slicer_key"
CONF_SLICER_CRL = "slicer_crl"

# Service identifiers
SERVICE_REWRITE_JSON = "bambu_lab_process_mqtt_payload"

# Service of the printer integration used to send payloads that must not
# join the rewrite chain (the app_cert_install command for get_version
# requests).
SERVICE_SEND_JSON = "send_json"

# Service call fields
ATTR_PAYLOAD = "payload"
ATTR_TO_PRINTER = "to_printer"
ATTR_SERIAL = "serial"

# Key under hass.data[DOMAIN] holding the direct synchronous rewrite
# callable for callers already on the event loop thread (a service call
# from the loop thread would deadlock: the caller blocks the loop while
# waiting for a coroutine that must run on it).
DATA_REWRITE_SYNC = "rewrite_sync"

# Key under hass.data[DOMAIN] holding printer device cert PEMs captured
# from app_cert_install reports (see device_cert.py), keyed by printer
# serial. Reports arrive FROM the printer and commands go TO it, so the
# key must not include the call direction. Each printer's cert public key
# encrypts its own command arguments (param/url -> *_enc).
DATA_DEVICE_CERTS = "device_certs"



# Template used to register the app cert + CRL with the printer.
# Mirrors APP_CERT_INSTALL_TEMPLATE from ha-bambulab.
APP_CERT_INSTALL_TEMPLATE = {
    "security": {
        "command": "app_cert_install",
        "sequence_id": "0",
        "app_cert": "",
        "crl": "",
    }
}

# The command used by integrations to ask the printer for its version.
# When this is present in a payload, the proxy injects the app cert
# registration command alongside it.
GET_VERSION_COMMAND = "get_version"