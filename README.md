# Bambu MQTT Signing Proxy

A Home Assistant custom integration that acts as a centralized signing proxy for Bambu Lab printer MQTT payloads.

## What it does

This integration exposes a **service** (`bambu_mqtt_proxy.bambu_lab_process_mqtt_payload`) that other integrations can call with a JSON string. The service returns modified versions of that JSON with:

1. **Signing-required signalling cleared** — the firmware signals MQTT signature requirements via bit fields: bit `0x20000000` of `print.fun` (hex) and bit `0x10` of `print.flag3` (the newer authorization control system). The proxy clears both bits so downstream consumers see the printer as not requiring signatures (the proxy signs on their behalf).
2. **App cert registration sent** — when the payload contains a `get_version` request, the proxy sends the `security.app_cert_install` command to the printer (via the bambu_lab `send_json` service) to register the app's certificate and CRL.
3. **Print payload signing** — messages whose first key is `print` are signed using the configured slicer certificate and private key (RSA-PKCS#1 v1.5 with SHA-256), and optional field encryption is applied using the printer's device certificate public key.

## Installation

### Via HACS (recommended)

1. Add this repository as a custom repository in HACS.
2. Install "Bambu MQTT Proxy".
3. Provide the necessary certificates during setup.
4. Once installed, the ha-bambulab integration will detect the new service and raise an issue to allow it's use. Allow it.

### Manual

1. Copy `custom_components/bambu_mqtt_proxy` into your Home Assistant `custom_components` directory.
2. Restart Home Assistant.
3. Add the integration.
4. Provide the necessary certificates during setup.
5. Once installed, the ha-bambulab integration will detect the new service and raise an issue to allow it's use. Allow it.

## Configuration

1. Go to **Settings → Devices & Services → Integrations**.
2. Click **Add Integration** and search for "Bambu MQTT Signing Proxy".
3. Provide all three of the following three certificate:
   - **Slicer certificate** — the PEM-encoded app certificate (leaf or chain).
   - **Slicer private key** — the PEM-encoded RSA private key used for signing.
   - **Slicer CRL** — the PEM-encoded certificate revocation list.
   These are Bambu's slicer certificates. **These are private credentials. This project does not ship them and gives no instructions on obtaining them** — you have to find or extract them yourself, and you alone are responsible for ensuring your use complies with the applicable terms and law.

All are required.

## Usage from other integrations

Call the service with a JSON string:

```yaml
service: bambu_mqtt_proxy.bambu_lab_process_mqtt_payload
data:
  payload: '{"print": {"command": "start", "url": "ftp://..."}}'
  to_printer: true
```

The service takes a `payload` (JSON string), the printer `serial`, and an optional `to_printer` flag. It returns `{"payload": <str>}` with the rewritten payload when it was modified, or `{"payload": null}` when the original should be used unchanged. If the call cannot be processed, the service raises and the caller keeps the original payload.

### Example: get_version request

If the input payload is a `get_version` request and the slicer cert and CRL are configured, the proxy sends the app cert install command to the printer via the bambu_lab `send_json` service before the request continues:

```json
{
  "security": {
    "command": "app_cert_install",
    "sequence_id": "2000",
    "app_cert": "<your cert PEM>",
    "crl": "<your CRL PEM>"
  }
}
```

The response is `{"payload": null}` — the `get_version` request itself is not modified.

## Dependencies

- `cryptography>=42.0.0` — for RSA signing, certificate parsing, and PKCS#1 v1.5 encryption.

## Contributing

If this integration is useful to you, you can [buy Adrian a coffee](https://Ko-fi.com/adriangarside).

## License

This project is licensed under the [MIT License](LICENSE).