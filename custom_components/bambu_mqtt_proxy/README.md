# Bambu MQTT Signing Proxy

Custom integration for Home Assistant that provides a centralized MQTT signing proxy service for Bambu Lab printers.

## Features

- Exposes a `bambu_mqtt_proxy.bambu_lab_process_mqtt_payload` service for signing and modifying MQTT payloads
- Strips signing-required flags from payloads
- Injects app certificate registration on `get_version` requests
- Signs `print` payloads using RSA-PKCS#1 v1.5 with SHA-256
- Optional field encryption using the printer's device certificate

## Installation

Copy the `custom_components/bambu_mqtt_proxy` directory into your Home Assistant `custom_components` folder and restart.

## Configuration

Use the Home Assistant UI to configure the integration with your slicer certificate, private key, and CRL.

## Service Usage

```yaml
service: bambu_mqtt_proxy.bambu_lab_process_mqtt_payload
data:
  payload: '{"print": {"command": "start"}}'
```

Returns `{"payload": "<rewritten JSON string>"}`.