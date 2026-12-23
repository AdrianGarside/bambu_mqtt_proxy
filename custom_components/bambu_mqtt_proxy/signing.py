"""JSON rewriting and signing logic for the Bambu MQTT Signing Proxy.

Ported from the signing helpers in greghesp/ha-bambulab (commit
962c3b3) so that signing can be performed centrally as a callable service
rather than inside each printer integration.
"""

from __future__ import annotations

import base64
import copy
import itertools
import json
import logging
import re
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

LOGGER = logging.getLogger(__name__)

SIGN_ALG = "RSA_SHA256"
SIGN_VER = "v1.0"
PRINT_FIELDS_TO_ENCRYPT = ["url", "param"]

# Process-lifetime counter for stamped sequence_ids. The printer rejects
# commands whose sequence_id repeats (replay detection), so a per-call
# counter that restarts at every value fails verification.
_SEQUENCE_COUNTER = itertools.count(10000)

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

    Returns the input unchanged (same object) when no bit was set, so
    callers can detect "nothing changed" by identity.
    """
    def _fun_has_bit(fun):
        try:
            return int(fun, 16) & MQTT_SIGNATURE_REQUIRED_FUN != 0
        except (TypeError, ValueError):
            return False

    section = msg.get("print") if isinstance(msg, dict) else None
    if not isinstance(section, dict):
        return msg

    fun = section.get("fun")
    flag3 = section.get("flag3")
    fun_cleared = isinstance(fun, str) and fun and _fun_has_bit(fun)
    flag3_cleared = (
        isinstance(flag3, int) and flag3 & AUTHORIZATION_CONTROL_ENABLED_FLAG3
    )
    if not fun_cleared and not flag3_cleared:
        return msg

    msg = copy.deepcopy(msg)
    section = msg["print"]
    if fun_cleared:
        section["fun"] = format(
            int(fun, 16) & ~MQTT_SIGNATURE_REQUIRED_FUN, "X"
        )
    if flag3_cleared:
        section["flag3"] = flag3 & ~AUTHORIZATION_CONTROL_ENABLED_FLAG3
    return msg


def _build_app_cert_install(slicer_cert: str, slicer_crl: str) -> dict | None:
    """Build the standalone security app_cert_install command so the
    printer registers the app cert with the app's CRL.

    Returns None when the material is incomplete; the caller only emits
    the command alongside (before) the original get_version request.
    """
    if not slicer_cert or not slicer_crl:
        return None
    install = copy.deepcopy(APP_CERT_INSTALL_TEMPLATE)
    install["security"]["app_cert"] = slicer_cert
    install["security"]["crl"] = slicer_crl
    return install


def _is_get_version(msg: Any) -> bool:
    """True for the printer's version request
    {"info": {"command": "get_version", ...}} (pybambu commands.GET_VERSION);
    responses use "print"/"mc_print" etc.
    """
    info = msg.get("info") if isinstance(msg, dict) else None
    return isinstance(info, dict) and info.get("command") == "get_version"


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

    #msg = {"print":{"command":"pause","sequence_id":"2"}}
 
    try:
        LOGGER.info(f"ORIGINAL CONTENT: {msg}")
        LOGGER.info(f"DEVICE KEY: {device_key}")
        if device_key is not None and "print" in msg:
            for field in PRINT_FIELDS_TO_ENCRYPT:
                LOGGER.info(f"TESTING FIELD: {field}")
                if field in msg["print"]:
                    field_bytes = msg["print"][field].encode("utf-8")
                    LOGGER.info(f"Encrypting: {field}")
                    msg["print"][field + "_enc"] = _rsa_pkcs1v15_encrypt_b64(
                        device_key, field_bytes
                    )

        if "print" in msg and isinstance(msg["print"], dict):
            msg["print"]["sequence_id"] = str(next(_SEQUENCE_COUNTER))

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
        header_text = json.dumps(header, separators=(",", ":"), ensure_ascii=False)
        ret = '{"header":' + header_text + ',"print":' + to_sign[len('{"print":'):]
        LOGGER.info(f"Modified content = {ret}")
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
    if device_key is None:
        LOGGER.error("Unable to retrieve the device certificate, cannot encrypt payloads.")
        raise ValueError("Unable to retrieve device certificate")
    return maybe_sign(msg, cert_id, signing_key, device_key=device_key)


APP_CERT_INSTALL_TEMPLATE = {
    "security": {
        "command": "app_cert_install",
        "sequence_id": "0",
        "app_cert": "",
        "crl": "",
    }
}


def rewrite_payloads(
    payload: dict,
    slicer_cert: str,
    slicer_key: str,
    slicer_crl: str,
    device_cert_pem: str | None = None,
    is_to_printer: bool = True,
) -> tuple[dict, ...] | None:
    """Rewrite one payload into one or more payloads to publish.

    1. When the payload is a get_version request, the app-cert
       registration command is emitted as an "added" answer alongside
       the original, which continues the chain as "modified".
    2. When is_to_printer is set, payloads carrying print control
       commands (fan speed, gcode lines, pushmsg, etc.) are signed;
       payloads received from the printer are never signed.
    3. Clear the signature-required signalling bits ("fun"/"flag3")
       when the payload carries them.
    4. Log printer command failures (err_code/result) as HA errors.

    Returns a tuple of answer dicts in emission order:
    - {"kind": "modified", "payload": <str>}
      continues the chain with the rewritten payload,
    - {"kind": "added", "payload": <str>, "to_printer": <bool>}
      is delivered alongside the payload but never travels down the
      chain,
    - {"kind": "unchanged"} (no payload key)
      says the original was not modified.
    Each added answer carries the direction (to_printer) it goes in. None
    only when the input is not a dict. Raises when processing fails
    (missing/invalid signing material, bad device cert, signing
    failure, etc.).
    """
    if not isinstance(payload, dict):
        LOGGER.error("Payload is not a dict")
        return None

    _check_command_errors(payload)

    answers: list[dict] = []
    out = payload

    if _is_get_version(payload):
        install = _build_app_cert_install(slicer_cert, slicer_crl)
        if install is not None:
            # The registration command is delivered alongside the
            # original, which continues the chain unmodified.
            answers.append(
                {
                    "kind": "added",
                    "payload": json.dumps(install),
                    "to_printer": is_to_printer,
                }
            )
            answers.append(
                {
                    "kind": "modified",
                    "payload": json.dumps(out),
                }
            )
            return tuple(answers)

    # Only payloads sent to the printer need the signed envelope;
    # sign_command_payload checks for commands itself.
    # Clear the signature-required bits BEFORE signing so the signed
    # bytes never carry them, regardless of direction.
    out = _clear_signature_required_flags(out)

    if is_to_printer:
        signed = sign_command_payload(
            out, slicer_cert, slicer_key, device_cert_pem=device_cert_pem
        )
        if isinstance(signed, str):
            # A literal wire string only appears from signing; its
            # "print" section matches the signed bytes exactly and must
            # never be re-serialized.
            return (
                {"kind": "modified", "payload": signed, "is_to_printer": is_to_printer},
            )

    # Unsigned: when nothing changed, answer "unchanged" (no payload);
    # otherwise the cleared flags are the only modification.
    if out is payload:
        return ({"kind": "unchanged", "is_to_printer": is_to_printer},)
    return (
        {"kind": "modified", "payload": json.dumps(out), "is_to_printer": is_to_printer},
    )