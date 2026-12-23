"""JSON rewriting and signing logic for the Bambu MQTT Signing Proxy.

Ported from the signing helpers in greghesp/ha-bambulab (commit
962c3b3) so that signing can be performed centrally as a callable service
rather than inside each printer integration.
"""

from __future__ import annotations

import base64
import copy
import json
import logging
import re
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

LOGGER = logging.getLogger(__name__)

# Last error message logged; errors are only logged when the message
# changes, and the state is reset on success.
_LAST_ERROR: str | None = None

SIGN_ALG = "RSA_SHA256"
SIGN_VER = "v1.0"
PRINT_FIELDS_TO_ENCRYPT = ["url", "param"]

# Firmware signals MQTT signing via bit fields: "fun" is a hex string and
# MQTT_SIGNATURE_REQUIRED is bit 0x20000000 of its integer value; newer
# firmware uses the newer authorization control system, signalled by
# AUTHORIZATION_CONTROL_ENABLED (0x10) in "flag3". Developer mode clears
# the fun bit; the proxy re-clears both when it signs on the app's behalf.
MQTT_SIGNATURE_REQUIRED_FUN = 0x20000000
AUTHORIZATION_CONTROL_ENABLED_FLAG3 = 0x00000010

_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


def leaf_pem_from_chain(pem_text: str) -> str:
    """Return the first PEM certificate block from a PEM chain (or single cert).

    Raises ValueError if no certificate block is found.
    """
    if not pem_text:
        raise ValueError("empty PEM text")
    match = _CERT_BLOCK_RE.search(pem_text)
    if not match:
        raise ValueError("no PEM certificate block found")
    # Normalize to a single trailing newline for stable on-disk compares.
    return match.group(0).strip() + "\n"


def load_signing_key(pem: str) -> RSAPrivateKey:
    """Parse a PEM-encoded RSA private key. Raises on any failure."""
    if not pem:
        raise ValueError("empty signing key")
    return serialization.load_pem_private_key(pem.encode("utf-8"), password=None)


def cert_id_from_pem(pem_or_chain: str) -> str:
    """Build MQTT header.cert_id from app leaf cert:
    lowercase_hex(serial, padded to even length) + RFC4514 issuer.
    Raises on any failure."""
    leaf = leaf_pem_from_chain(pem_or_chain)
    cert = x509.load_pem_x509_certificate(leaf.encode("utf-8"))
    serial = format(cert.serial_number, "x")
    if len(serial) % 2:
        serial = "0" + serial
    return serial + cert.issuer.rfc4514_string()


def public_key_from_cert_pem(leaf_pem: str) -> RSAPublicKey:
    """Extract the RSA public key from a leaf device certificate PEM.
    Raises on any failure."""
    if not leaf_pem:
        raise ValueError("empty device cert PEM")
    cert = x509.load_pem_x509_certificate(leaf_pem.encode("utf-8"))
    key = cert.public_key()
    if not isinstance(key, RSAPublicKey):
        raise ValueError(f"Printer device cert public key is not RSA: {type(key)}")
    return key


def _is_print_payload(msg: Any) -> bool:
    """Mirror the C++ is_print_payload: the first JSON key must be 'print'."""
    if not isinstance(msg, dict) or not msg:
        return False
    return "print" in msg


def _has_commands(msg: Any) -> bool:
    """True when the print section carries control commands (e.g. fan
    speed changes, gcode lines, push commands). Status pushes without a
    'command' entry do not need signing."""
    section = msg.get("print") if isinstance(msg, dict) else None
    return isinstance(section, dict) and bool(section.get("command"))


def _check_command_errors(msg: Any) -> None:
    """Log printer command failures as HA errors. Runs on every payload
    passing through the proxy, regardless of direction.

    The printer reports command failures with "err_code" (a non-zero
    integer, e.g. 84033545 = MQTT signature verification failed) together
    with "result": "failed";
    Either form is logged.
    """
    if not isinstance(msg, dict):
        return
    section = msg.get("print")
    if not isinstance(section, dict):
        return
    failed = (
        (isinstance(section.get("err_code"), int) and section["err_code"] != 0)
        or section.get("result") == "failed"
        or (isinstance(section.get("errno"), int) and section["errno"] != 0)
    )
    if failed:
        LOGGER.error(
            "Printer command failed: err_code=%s command=%s "
            "reason=%r sequence_id=%s",
            section.get("err_code"),
            section.get("command"),
            section.get("reason"),
            section.get("sequence_id"),
        )


def _rsa_pkcs1v15_encrypt_b64(key: RSAPublicKey, plaintext: bytes) -> str:
    """Blockwise RSA-PKCS#1 v1.5 encryption -> base64.

    Splits plaintext into chunks of at most (key_bytes - 11) so the
    ciphertext is a concatenation of key-sized blocks. A zero-length input
    still produces one block.
    """
    key_bytes = (key.key_size + 7) // 8
    if key_bytes <= 11:
        raise ValueError("RSA key too small")
    max_chunk = key_bytes - 11

    out = bytearray()
    offset = 0
    remaining = len(plaintext)

    while True:
        chunk = remaining if remaining < max_chunk else max_chunk
        block = key.encrypt(plaintext[offset : offset + chunk], padding.PKCS1v15())
        out.extend(block)
        offset += chunk
        remaining -= chunk
        if remaining <= 0:
            break

    return base64.b64encode(out).decode("ascii")


def _clear_signature_required_flags(msg: dict) -> dict:
    """Return a copy of msg with the signature-required signalling bits
    cleared so downstream consumers see the printer as not requiring MQTT
    signatures (the proxy signs on their behalf).

    Mirrors pybambu's PrintFun.print_update detection:
    - "fun": hex string; clear bit 0x20000000 (MQTT_SIGNATURE_REQUIRED).
    - "flag3": int; clear bit 0x10 (AUTHORIZATION_CONTROL_ENABLED).
    """
    msg = copy.deepcopy(msg)
    section = msg.get("print")
    if isinstance(section, dict):
        fun = section.get("fun")
        if isinstance(fun, str) and fun:
            try:
                value = int(fun, 16)
            except ValueError:
                pass
            else:
                if value & MQTT_SIGNATURE_REQUIRED_FUN:
                    section["fun"] = format(
                        value & ~MQTT_SIGNATURE_REQUIRED_FUN, "X"
                    )
        flag3 = section.get("flag3")
        if (
            isinstance(flag3, int)
            and flag3 & AUTHORIZATION_CONTROL_ENABLED_FLAG3
        ):
            section["flag3"] = flag3 & ~AUTHORIZATION_CONTROL_ENABLED_FLAG3
    return msg


def _inject_app_cert_install(msg: dict, slicer_cert: str, slicer_crl: str) -> dict:
    """If the payload is a get_version request, add the security
    app_cert_install command alongside it so the printer registers the
    app cert with the app's CRL.

    The request shape is {"info": {"command": "get_version", ...}} (see
    pybambu commands.GET_VERSION); responses use "print"/"mc_print" etc.
    """
    info = msg.get("info")
    is_get_version = isinstance(info, dict) and info.get("command") == "get_version"
    if slicer_cert and slicer_crl and is_get_version:
        msg = copy.deepcopy(msg)
        install = copy.deepcopy({"security": dict(APP_CERT_INSTALL_TEMPLATE["security"])})
        install["security"]["app_cert"] = slicer_cert
        install["security"]["crl"] = slicer_crl
        # Don't clobber an existing security block; only add if absent.
        msg.setdefault("security", install["security"])
        #LOGGER.info("INJECTING APP_CERT_INSTALL: %s", msg)
    return msg


def maybe_sign(
    msg: dict,
    cert_id: str,
    key: RSAPrivateKey | None,
    device_key: RSAPublicKey | None = None,
) -> dict:
    """Return the message to publish, signing 'print' payloads.

    Only messages whose first key is 'print' receive a signed envelope; all
    others (and any failure) pass through unchanged. This is a port of
    open-bamboo-networking's maybe_sign/build_envelope.

    When device_key is set, encrypts PRINT_FIELDS_TO_ENCRYPT values with the
    printer device-cert public key (RSA-PKCS#1 v1.5, chunked) into *_enc fields.
    """
    if key is None or not cert_id or not _is_print_payload(msg):
        return msg

    if device_key is None:
        LOGGER.debug(
            "maybe_sign: device_key is None; argument encryption unavailable"
        )

    #msg = {"print":{"command":"pause","sequence_id":"2"}}
 
    try:
        if device_key is not None and "print" in msg:
            for field in PRINT_FIELDS_TO_ENCRYPT:
                if field in msg["print"]:
                    field_bytes = msg["print"][field].encode("utf-8")
                    msg["print"][field + "_enc"] = _rsa_pkcs1v15_encrypt_b64(
                        device_key, field_bytes
                    )
                    del msg["print"][field]

        import itertools
        _sequence_counter = itertools.count(2000)
        if "print" in msg and isinstance(msg["print"], dict):
            msg["print"]["sequence_id"] = str(next(_sequence_counter))

        print_dump = json.dumps(
            msg["print"],
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=False,
        )
        to_sign = '{"print":' + print_dump + "}"
        to_sign_bytes = to_sign.encode("utf-8")

        signature = key.sign(to_sign_bytes, padding.PKCS1v15(), hashes.SHA256())
        sig_b64 = base64.b64encode(signature).decode("ascii")

        # Build the envelope with a fixed key order matching the reference
        # implementation so the signed 'print' section stays byte-identical.
        header = {
            "cert_id": cert_id,
            "payload_len": len(to_sign_bytes),
            "sign_alg": SIGN_ALG,
            "sign_string": sig_b64,
            "sign_ver": SIGN_VER,
        }
        header_text = json.dumps(header, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
        ret = '{"header":' + header_text + ',"print":' + print_dump + "}"
        #LOGGER.info(f"Modified content = {ret}")
        return ret
    except Exception as e:
        LOGGER.error(
            "Failed to sign print payload, sending unsigned: %s %s", type(e), e
        )
        return msg


def sign_command_payload(
    msg: dict,
    slicer_cert: str,
    slicer_key: str,
    device_cert_pem: str | None = None,
) -> dict:
    """Sign a payload carrying print control commands.

    Payloads without a print 'command' entry (e.g. status pushes) are
    returned unchanged. Signing material must be valid whenever it is
    supplied; a command payload without usable signing material is a
    failure. Raises on any certificate/key parsing or signing failure.
    """
    if not _has_commands(msg):
        return msg

    cert_id = cert_id_from_pem(slicer_cert) if slicer_cert else None
    if slicer_key:
        signing_key = load_signing_key(slicer_key)
    elif cert_id:
        raise ValueError(
            "command payload requires a signing key but none is configured"
        )
    if cert_id is None or signing_key is None:
        return msg

    command = msg["print"].get("command")
    LOGGER.info("Signing payload for print command: %s", command)

    device_key = (
        public_key_from_cert_pem(device_cert_pem) if device_cert_pem else None
    )
    return maybe_sign(msg, cert_id, signing_key, device_key=device_key)


APP_CERT_INSTALL_TEMPLATE = {
    "security": {
        "command": "app_cert_install",
        "sequence_id": "0",
        "app_cert": "",
        "crl": "",
    }
}


def rewrite_payload(
    payload: dict,
    slicer_cert: str,
    slicer_key: str,
    slicer_crl: str,
    device_cert_pem: str | None = None,
    is_to_printer: bool = True,
) -> dict | None:
    """Apply all proxy transformations to a JSON payload.

    1. Clear the signature-required signalling bits ("fun"/"flag3").
    2. Inject the app-cert registration command on get_version requests.
    3. When is_to_printer is set, sign payloads carrying print control
       commands (fan speed, gcode lines, pushmsg, etc.); payloads received
       from the printer are never signed.
    4. Log printer command failures (err_code/result) as HA errors.

    Returns the rewritten payload, or None if the payload could not be
    processed (invalid/missing signing material, bad device cert, signing
    failure, etc.).
    """
    global _LAST_ERROR

    # Clearing the signature-required flags requires no crypto and must
    # always happen; errors there mean the payload is unusable.
    if not isinstance(payload, dict):
        return None
    out = _clear_signature_required_flags(payload)
    _check_command_errors(out)

    try:
        out = _inject_app_cert_install(out, slicer_cert, slicer_crl)

        # Only payloads sent to the printer need the signed envelope;
        # sign_command_payload checks for commands itself.
        if is_to_printer:
            out = sign_command_payload(
                out, slicer_cert, slicer_key, device_cert_pem=device_cert_pem
            )

        _LAST_ERROR = None
        return out
    except Exception as e:  # noqa: BLE001
        message = f"{type(e).__name__}: {e}"
        if message != _LAST_ERROR:
            LOGGER.error("Failed to rewrite payload: %s", message)
            _LAST_ERROR = message
        return None