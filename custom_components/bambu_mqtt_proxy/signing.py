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

_LOGGER = logging.getLogger(__name__)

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
    lowercase_hex(serial) + RFC4514 issuer. Raises on any failure."""
    leaf = leaf_pem_from_chain(pem_or_chain)
    cert = x509.load_pem_x509_certificate(leaf.encode("utf-8"))
    return format(cert.serial_number, "x") + cert.issuer.rfc4514_string()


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
    app cert with the app's CRL."""
    if slicer_cert and slicer_crl and msg.get("get_version") is not None:
        msg = copy.deepcopy(msg)
        install = copy.deepcopy({"security": dict(APP_CERT_INSTALL_TEMPLATE["security"])})
        install["security"]["app_cert"] = slicer_cert
        install["security"]["crl"] = slicer_crl
        # Don't clobber an existing security block; only add if absent.
        msg.setdefault("security", install["security"])
    return msg


def maybe_sign(
    msg: dict,
    cert_id: str,
    key: RSAPrivateKey,
    device_key: RSAPublicKey | None = None,
) -> dict:
    """Return the message to publish, signing 'print' payloads.

    Only messages whose first key is 'print' receive a signed envelope;
    all others pass through unchanged. When device_key is set, encrypts
    PRINT_FIELDS_TO_ENCRYPT values with the printer device-cert public key
    (RSA-PKCS#1 v1.5, chunked) into *_enc fields.

    Raises on any signing/encryption failure so the caller can treat the
    payload as unprocessable.
    """
    if not _is_print_payload(msg):
        return msg

    if device_key is None:
        _LOGGER.debug("maybe_sign: device_key is None; argument encryption unavailable")

    if device_key is not None and "print" in msg:
        for field in PRINT_FIELDS_TO_ENCRYPT:
            if field in msg["print"]:
                field_bytes = msg["print"][field].encode("utf-8")
                msg["print"][field + "_enc"] = _rsa_pkcs1v15_encrypt_b64(
                    device_key, field_bytes
                )

    print_dump = json.dumps(msg["print"])
    to_sign = '{ "print": ' + print_dump + "}"
    to_sign_bytes = to_sign.encode("utf-8")

    signature = key.sign(to_sign_bytes, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.b64encode(signature).decode("ascii")

    return {
        "header": {
            "cert_id": cert_id,
            "payload_len": len(to_sign_bytes),
            "sign_alg": SIGN_ALG,
            "sign_string": sig_b64,
            "sign_ver": SIGN_VER,
        },
        "print": json.loads(print_dump),
    }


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
) -> dict | None:
    """Apply all proxy transformations to an incoming JSON payload.

    1. Clear the signature-required signalling bits ("fun"/"flag3").
    2. Inject the app-cert registration command on get_version requests.
    3. Sign 'print' payloads when signing material is configured.

    Returns the rewritten payload, or None if the payload could not be
    processed (invalid/missing signing material, bad device cert, signing
    failure, etc.).
    """
    global _LAST_ERROR
    try:
        out = _clear_signature_required_flags(payload)
        out = _inject_app_cert_install(out, slicer_cert, slicer_crl)

        # Signing material must be valid whenever it is supplied; a
        # 'print' payload without usable signing material is a failure.
        cert_id = None
        signing_key = None
        if slicer_cert:
            cert_id = cert_id_from_pem(slicer_cert)
            if slicer_key:
                signing_key = load_signing_key(slicer_key)
            elif _is_print_payload(out):
                raise ValueError(
                    "print payload requires a signing key but none is configured"
                )
        device_key = (
            public_key_from_cert_pem(device_cert_pem) if device_cert_pem else None
        )

        if signing_key is not None and cert_id:
            out = maybe_sign(out, cert_id, signing_key, device_key=device_key)

        _LAST_ERROR = None
        return out
    except Exception as e:  # noqa: BLE001
        message = f"{type(e).__name__}: {e}"
        if message != _LAST_ERROR:
            _LOGGER.error("Failed to rewrite payload: %s", message)
            _LAST_ERROR = message
        return None