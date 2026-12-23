"""Constants for the Bambu MQTT Signing Proxy integration."""

from __future__ import annotations

DOMAIN = "bambu_mqtt_proxy"

# Config entry / options keys
CONF_SLICER_CERT = "slicer_cert"
CONF_SLICER_KEY = "slicer_key"
CONF_SLICER_CRL = "slicer_crl"

# Service identifiers
SERVICE_REWRITE_JSON = "rewrite_json"
WS_TYPE_REWRITE_JSON = "bambu_mqtt_proxy/rewrite_json"

# Payload keys that indicate signing is required; the proxy strips them
# so downstream consumers see a plain (already-signed) payload.
SIGN_REQUIRED_KEYS = ("sign_required", "signature_required", "signing_required")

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