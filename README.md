# Bambu MQTT Signing Proxy

A Home Assistant custom integration that acts as a centralized signing proxy for Bambu Lab printer MQTT payloads.

## What it does

This integration exposes a **service** (`bambu_mqtt_proxy.bambu_lab_process_mqtt_payload`) that other integrations can call with a JSON string. The service returns modified versions of that JSON with:

1. **Signing-required signalling cleared** — the firmware signals MQTT signature requirements via bit fields: bit `0x20000000` of `print.fun` (hex) and bit `0x10` of `print.flag3` (the newer authorization control system). The proxy clears both bits so downstream consumers see the printer as not requiring signatures (the proxy signs on their behalf).
2. **App cert registration injected** — when the payload contains a `get_version` request, the proxy automatically injects the `security.app_cert_install` command to register the app's certificate and CRL with the printer.
3. **Print payload signing** — messages whose first key is `print` are signed using the configured slicer certificate and private key (RSA-PKCS#1 v1.5 with SHA-256), and optional field encryption is applied using the printer's device certificate public key.

## Installation

### Via HACS (recommended)

1. Add this repository as a custom repository in HACS.
2. Install "Bambu MQTT Proxy".
3. Restart Home Assistant.

### Manual

1. Copy `custom_components/bambu_mqtt_proxy` into your Home Assistant `custom_components` directory.
2. Restart Home Assistant.

## Configuration

1. Go to **Settings → Devices & Services → Integrations**.
2. Click **Add Integration** and search for "Bambu MQTT Signing Proxy".
3. Provide the following three certificate strings:
   - **Slicer certificate** — the PEM-encoded app certificate (leaf or chain).
   - **Slicer private key** — the PEM-encoded RSA private key used for signing.
   - **Slicer CRL** — the PEM-encoded certificate revocation list.

At least the certificate and private key must be provided for signing to work. The CRL is optional but recommended.

## Usage from other integrations

Call the service with a JSON string:

```yaml
service: bambu_mqtt_proxy.bambu_lab_process_mqtt_payload
data:
  payload: '{"print": {"command": "start", "url": "ftp://..."}}'
  is_to_printer: true
```

The service returns a response dict with a `payloads` key: a list of answers, each with `kind` (`"modified"`, `"added"`, or `"unchanged"`), the JSON string `payload`, and the `is_to_printer` direction flag. `"modified"` answers continue the chain as the in-flight payload; `"added"` answers are delivered alongside the printer without joining the chain. An empty or missing `payloads` list means the proxy declined to modify the payload, so the original is used as-is. If the call cannot be processed, `payloads` is `null` and the error is logged.

### Example: get_version request

If the input payload is:

```json
{"get_version": {"module": ["core"], "version": 1}}
```

And the slicer cert and CRL are configured, the output will include the app cert install command:

```json
{
  "get_version": {"module": ["core"], "version": 1},
  "security": {
    "command": "app_cert_install",
    "sequence_id": "0",
    "app_cert": "<your cert PEM>",
    "crl": "<your CRL PEM>"
  }
}
```

## Dependencies

- `cryptography>=42.0.0` — for RSA signing, certificate parsing, and PKCS#1 v1.5 encryption.

## License

MIT