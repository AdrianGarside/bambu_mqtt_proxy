"""Tests for the payload rewriting and signing logic in signing.py."""

from __future__ import annotations

import base64
import datetime
import json

import pytest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


# ---------------------------------------------------------------------------
# Flag clearing
# ---------------------------------------------------------------------------


class TestClearSignatureRequiredFlags:
    def test_fun_bit_cleared(self, signing_mod):
        # Matches ha-bambulab test vectors: dev mode bit 0x20000000.
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "3EC1AFFF9CFF"}}
        )
        assert int(out["print"]["fun"], 16) == 0x3EC18FFF9CFF

    def test_fun_without_bit_unchanged(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "10000000"}}
        )
        assert out["print"]["fun"] == "10000000"

    def test_fun_invalid_hex_tolerated(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "zz"}}
        )
        assert out["print"]["fun"] == "zz"

    def test_empty_fun_tolerated(self, signing_mod):
        out = signing_mod._clear_signature_required_flags({"print": {"fun": ""}})
        assert out["print"]["fun"] == ""

    def test_flag3_bit_cleared(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"flag3": 0x10 | 0x10000}}
        )
        # Only AUTHORIZATION_CONTROL_ENABLED (0x10) is cleared; SUPPORTED
        # (0x10000) remains.
        assert out["print"]["flag3"] == 0x10000

    def test_both_bits_cleared(self, signing_mod):
        out = signing_mod._clear_signature_required_flags(
            {"print": {"fun": "20000000", "flag3": 0x10}}
        )
        assert int(out["print"]["fun"], 16) == 0
        assert out["print"]["flag3"] == 0

    def test_payload_without_print_unchanged(self, signing_mod):
        payload = {"info": {"sequence_id": "0", "command": "get_version"}}
        out = signing_mod._clear_signature_required_flags(payload)
        assert out == payload

    def test_original_not_mutated(self, signing_mod):
        payload = {"print": {"fun": "20000000"}}
        signing_mod._clear_signature_required_flags(payload)
        assert payload["print"]["fun"] == "20000000"

    def test_unchanged_returns_same_object(self, signing_mod):
        # Identity signals "nothing changed" to the caller.
        payload = {"print": {"state": "RUNNING"}}
        assert signing_mod._clear_signature_required_flags(payload) is payload


# ---------------------------------------------------------------------------
# Command detection
# ---------------------------------------------------------------------------


class TestHasCommands:
    def test_command_present(self, signing_mod):
        assert signing_mod._has_commands({"print": {"command": "fan_speed_set"}})

    def test_status_push_without_command(self, signing_mod):
        assert not signing_mod._has_commands({"print": {"state": "RUNNING"}})

    def test_empty_command_is_falsy(self, signing_mod):
        assert not signing_mod._has_commands({"print": {"command": ""}})

    def test_non_dict(self, signing_mod):
        assert not signing_mod._has_commands("junk")


# ---------------------------------------------------------------------------
# PEM helpers
# ---------------------------------------------------------------------------


class TestPemHelpers:
    def test_leaf_pem_from_single_cert(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        leaf = signing_mod.leaf_pem_from_chain(cert_pem)
        assert leaf.startswith("-----BEGIN CERTIFICATE-----")
        assert leaf.endswith("-----\n") or leaf.endswith("-----")

    def test_leaf_pem_rejects_garbage(self, signing_mod):
        with pytest.raises(ValueError):
            signing_mod.leaf_pem_from_chain("not a cert")

    def test_leaf_pem_rejects_empty(self, signing_mod):
        with pytest.raises(ValueError):
            signing_mod.leaf_pem_from_chain("")

    def test_cert_id_format(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        # lowercase hex serial ("3039" for 12345) + RFC4514 issuer.
        assert cert_id.startswith("3039")
        assert "CN=test" in cert_id

    def test_cert_id_serial_padded_to_even_hex(self, signing_mod):
        # Reference impl left-pads odd-length serial hex with "0"
        # (e.g. serial 0xFF -> "0ff", not "ff").
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(0xFFF)
            .not_valid_before(datetime.datetime(2024, 1, 1))
            .not_valid_after(datetime.datetime(2030, 1, 1))
            .sign(key, hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        assert cert_id.startswith("0fffCN=test")

    def test_load_signing_key_rejects_garbage(self, signing_mod):
        with pytest.raises(Exception):
            signing_mod.load_signing_key("not a key")


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


def _parse_envelope(signing_mod, wire: str) -> tuple[dict, str]:
    """Split a maybe_sign wire string back into (header, signed bytes).

    maybe_sign returns a literal wire string: '{"header":<header>,"print":
    <print_dump>}' built from the exact bytes that were signed. The
    signed blob is '{"print":' + everything after the '{"header":...,'
    separator, which already ends with the blob's closing brace.
    """
    prefix = '{"header":'
    assert wire.startswith(prefix)
    rest = wire[len(prefix):]
    header, sep, print_part = rest.partition(',"print":')
    assert sep, f"envelope without print section: {wire!r}"
    return json.loads(header), '{"print":' + print_part


def _signed_bytes(signing_mod, wire: str) -> tuple[dict, bytes]:
    """Return (header, exact signed bytes) for a maybe_sign wire string."""
    header, to_sign = _parse_envelope(signing_mod, wire)
    return header, to_sign.encode("utf-8")


class TestMaybeSign:
    def test_print_payload_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        wire = signing_mod.maybe_sign(
            {"print": {"command": "fan_speed_set"}}, cert_id, key
        )
        assert isinstance(wire, str)
        header, to_sign_bytes = _signed_bytes(signing_mod, wire)
        assert header["sign_alg"] == "RSA_SHA256"
        assert header["sign_ver"] == "v1.0"
        assert header["cert_id"] == cert_id
        assert header["sign_string"]
        # The signature must verify against the exact signed bytes.
        key.public_key().verify(
            base64.b64decode(header["sign_string"]),
            to_sign_bytes,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        assert header["payload_len"] == len(to_sign_bytes)

    def test_print_section_matches_signed_bytes(self, signing_mod, rsa_material):
        # The envelope's print section is exactly the signed print dump.
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        payload = {"print": {"command": "fan_speed_set"}}
        wire = signing_mod.maybe_sign(payload, cert_id, key)
        _, to_sign_bytes = _signed_bytes(signing_mod, wire)
        section = json.loads(to_sign_bytes[len(b'{"print":') : -1])
        assert section["command"] == "fan_speed_set"
        # The envelope's print tail is the signed blob minus its prefix.
        assert wire.endswith(to_sign_bytes.decode("utf-8")[len('{"print":'):])

    def test_no_key_passthrough(self, signing_mod, rsa_material):
        # key=None must pass the payload through unsigned.
        cert_pem, _ = rsa_material
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        payload = {"print": {"command": "fan_speed_set"}}
        assert signing_mod.maybe_sign(payload, cert_id, None) == payload

    def test_param_encrypted_when_device_key_set(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        device_key = signing_mod.public_key_from_cert_pem(cert_pem)
        wire = signing_mod.maybe_sign(
            {"print": {"command": "gcode_line", "param": "M106 P10 S0\n"}},
            cert_id,
            key,
            device_key=device_key,
        )
        header, to_sign_bytes = _signed_bytes(signing_mod, wire)
        section = json.loads(to_sign_bytes[len(b'{"print":') : -1])
        # The encrypted param is added alongside the plaintext one.
        assert "param_enc" in section
        assert section["param"] == "M106 P10 S0\n"
        # The signature covers the exact signed bytes.
        key.public_key().verify(
            base64.b64decode(header["sign_string"]),
            to_sign_bytes,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )

    def test_sign_failure_passes_through_unsigned(self, signing_mod, rsa_material):
        # A signing failure must not lose the payload: return it unsigned.
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)

        class Boom:
            def sign(self, *args, **kwargs):
                raise RuntimeError("boom")

        out = signing_mod.maybe_sign(
            {"print": {"command": "fan_speed_set"}}, cert_id, Boom()
        )
        # Unsigned pass-through: the payload dict, with whatever edits
        # signing got as far as (e.g. a stamped sequence_id).
        assert out["print"]["command"] == "fan_speed_set"
        assert "header" not in out

    def test_sequence_id_monotonic_across_calls(self, signing_mod, rsa_material):
        # The printer treats a repeated sequence_id as a replay and fails
        # verification, so the counter must span calls, not restart.
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        seq_ids = []
        for _ in range(3):
            wire = signing_mod.maybe_sign(
                {"print": {"command": "gcode_line"}}, cert_id, key
            )
            _, to_sign_bytes = _signed_bytes(signing_mod, wire)
            section = json.loads(to_sign_bytes[len(b'{"print":') : -1])
            seq_ids.append(int(section["sequence_id"]))
        assert seq_ids == sorted(set(seq_ids))

    def test_non_print_payload_passthrough(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        payload = {"info": {"sequence_id": "0", "command": "get_version"}}
        assert signing_mod.maybe_sign(payload, cert_id, key) == payload


# ---------------------------------------------------------------------------
# sign_command_payload
# ---------------------------------------------------------------------------


class TestSignCommandPayload:
    def test_status_push_passthrough(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        payload = {"print": {"state": "RUNNING"}}
        out = signing_mod.sign_command_payload(payload, cert_pem, key_pem)
        assert out == payload

    def test_command_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.sign_command_payload(
            {"print": {"command": "fan_speed_set"}}, cert_pem, key_pem,
            device_cert_pem=cert_pem,
        )
        assert isinstance(out, str)
        header, _ = _parse_envelope(signing_mod, out)
        assert header["sign_string"]

    def test_cert_without_key_raises(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        with pytest.raises(ValueError):
            signing_mod.sign_command_payload(
                {"print": {"command": "fan_speed_set"}}, cert_pem, ""
            )

    def test_broken_cert_raises(self, signing_mod):
        with pytest.raises(ValueError):
            signing_mod.sign_command_payload(
                {"print": {"command": "fan_speed_set"}}, "broken", "key"
            )

    def test_no_material_passthrough(self, signing_mod):
        payload = {"print": {"command": "fan_speed_set"}}
        assert signing_mod.sign_command_payload(payload, "", "") == payload


# ---------------------------------------------------------------------------
# app_cert_install command building
# ---------------------------------------------------------------------------


class TestBuildAppCertInstall:
    def test_command_built(self, signing_mod):
        out = signing_mod._build_app_cert_install("CERT", "CRL")
        assert out["security"]["command"] == "app_cert_install"
        assert out["security"]["app_cert"] == "CERT"
        assert out["security"]["crl"] == "CRL"
        assert out["security"]["sequence_id"] == "0"

    def test_template_not_mutated(self, signing_mod):
        signing_mod._build_app_cert_install("CERT", "CRL")
        assert signing_mod.APP_CERT_INSTALL_TEMPLATE["security"]["app_cert"] == ""

    def test_no_command_without_cert(self, signing_mod):
        assert signing_mod._build_app_cert_install("", "CRL") is None

    def test_no_command_without_crl(self, signing_mod):
        assert signing_mod._build_app_cert_install("CERT", "") is None


class TestIsGetVersion:
    def test_get_version_detected(self, signing_mod):
        payload = {"info": {"sequence_id": "0", "command": "get_version"}}
        assert signing_mod._is_get_version(payload)

    def test_other_info_commands_not_detected(self, signing_mod):
        payload = {"info": {"sequence_id": "0", "command": "pushmsg"}}
        assert not signing_mod._is_get_version(payload)

    def test_non_dict(self, signing_mod):
        assert not signing_mod._is_get_version("junk")


# ---------------------------------------------------------------------------
# rewrite_payloads (end-to-end)
# ---------------------------------------------------------------------------


class TestRewritePayloads:
    def test_status_push_no_command_unsigned(self, signing_mod, rsa_material):
        # A status push has no 'command', so it is not signed even with
        # valid material; only the flags are cleared.
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payloads(
            {"print": {"fun": "3EC1AFFF9CFF", "state": "RUNNING"}},
            cert_pem,
            key_pem,
            "",
        )
        assert len(out) == 1
        answer = out[0]
        assert answer["kind"] == "modified"
        assert answer["is_to_printer"] is True
        section = json.loads(answer["payload"])
        assert "header" not in section
        assert "command" not in section["print"]
        assert int(section["print"]["fun"], 16) & 0x20000000 == 0

    def test_command_with_flags_cleared_before_signing(self, signing_mod, rsa_material):
        # A payload with both command and flags is signed after the
        # flags are cleared.
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payloads(
            {"print": {"command": "fan_speed_set", "fun": "3EC1AFFF9CFF"}},
            cert_pem,
            key_pem,
            "",
            device_cert_pem=cert_pem,
        )
        assert len(out) == 1
        header, to_sign_bytes = _signed_bytes(signing_mod, out[0]["payload"])
        assert header["sign_string"]
        section = json.loads(to_sign_bytes[len(b'{"print":') : -1])
        assert int(section["fun"], 16) & 0x20000000 == 0

    def test_command_payload_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payloads(
            {"print": {"command": "fan_speed_set", "speed": 5000}},
            cert_pem,
            key_pem,
            "",
            device_cert_pem=cert_pem,
        )
        assert len(out) == 1
        wire = out[0]["payload"]
        header, to_sign_bytes = _signed_bytes(signing_mod, wire)
        assert header["sign_string"]
        # The signature must verify against the exact signed bytes.
        key = serialization.load_pem_private_key(key_pem.encode(), password=None)
        key.public_key().verify(
            base64.b64decode(header["sign_string"]),
            to_sign_bytes,
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        assert header["payload_len"] == len(to_sign_bytes)

    def test_command_payload_broken_cert_raises(self, signing_mod):
        with pytest.raises(ValueError):
            signing_mod.rewrite_payloads(
                {"print": {"command": "gcode_line", "line": "M105"}},
                "broken",
                "",
                "",
                is_to_printer=True,
            )

    def test_command_payload_missing_key_raises(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        with pytest.raises(ValueError):
            signing_mod.rewrite_payloads(
                {"print": {"command": "fan_speed_set"}}, cert_pem, "", ""
            )

    def test_received_command_payload_unchanged_returns_unchanged_answer(self, signing_mod):
        # Received payloads are never signed; without flags to clear
        # nothing changes, so the original is answered as "unchanged".
        payload = {"print": {"command": "some_report"}}
        out = signing_mod.rewrite_payloads(
            payload, "", "", "", is_to_printer=False
        )
        assert out == ({"kind": "unchanged", "is_to_printer": False},)

    def test_received_command_payload_broken_material_ok(self, signing_mod):
        # Received payloads never touch signing material, so broken
        # material must not cause a failure.
        payload = {"print": {"command": "some_report", "flag3": 0x10}}
        out = signing_mod.rewrite_payloads(
            payload, "broken", "broken", "", is_to_printer=False
        )
        assert out[0]["payload"] == json.dumps(
            {"print": {"command": "some_report", "flag3": 0}}
        )

    def test_status_push_no_material_no_change(self, signing_mod):
        # Nothing to sign, no flags set: the original is "unchanged".
        out = signing_mod.rewrite_payloads(
            {"print": {"fun": "10000000"}}, "", "", ""
        )
        assert out == ({"kind": "unchanged", "is_to_printer": True},)

    def test_get_version_returns_cert_install_then_original(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        original = {"info": {"sequence_id": "0", "command": "get_version"}}
        out = signing_mod.rewrite_payloads(
            original, cert_pem, key_pem, "CRL"
        )
        assert len(out) == 2
        # The registration command is delivered alongside the original,
        # which continues the chain unmodified.
        assert out[0]["kind"] == "added"
        assert out[1]["kind"] == "modified"
        install = json.loads(out[0]["payload"])
        assert install["security"]["command"] == "app_cert_install"
        assert install["security"]["app_cert"] == cert_pem
        assert install["security"]["crl"] == "CRL"
        # The original goes on unmodified after it.
        assert json.loads(out[1]["payload"]) == original
        assert all(a["is_to_printer"] is True for a in out)

    def test_get_version_without_crl_returns_unchanged(self, signing_mod, rsa_material):
        # No cert install possible: the original is answered "unchanged".
        cert_pem, key_pem = rsa_material
        original = {"info": {"sequence_id": "0", "command": "get_version"}}
        out = signing_mod.rewrite_payloads(
            original, cert_pem, key_pem, ""
        )
        assert out == ({"kind": "unchanged", "is_to_printer": True},)

    def test_non_dict_payload_passthrough(self, signing_mod, rsa_material):
        # Not a dict: declined (None), the original goes on as-is.
        cert_pem, key_pem = rsa_material
        assert signing_mod.rewrite_payloads("junk", cert_pem, key_pem, "") is None

    def test_passthrough_without_material(self, signing_mod):
        payload = {"foo": 1}
        out = signing_mod.rewrite_payloads(payload, "", "", "")
        assert out == ({"kind": "unchanged", "is_to_printer": True},)


class TestCommandErrorLogging:
    def test_nonzero_errno_logged_as_error(self, signing_mod, caplog):
        # Printer command failure report using "errno": errno != 0.
        payload = {
            "print": {
                "command": "set_fan",
                "errno": 3,
                "fan_index": 10,
                "is_from_mqtt": True,
                "reason": "fan blocked",
                "sequence_id": "2019",
                "speed": 100,
                "timestamp": 1797998358829,
            }
        }
        with caplog.at_level("ERROR"):
            out = signing_mod.rewrite_payloads(
                payload, "", "", "", is_to_printer=False
            )
        assert out[0]["kind"] == "unchanged"  # nothing changed, but the failure was logged
        assert any(
            "set_fan" in r.getMessage()
            and "fan blocked" in r.getMessage()
            for r in caplog.records
        )

    def test_err_code_failure_logged(self, signing_mod, caplog):
        # Real printer failure report: err_code + result "failed" (e.g.
        # MQTT signature verification failure), no errno field at all.
        payload = {
            "print": {
                "command": "gcode_line",
                "err_code": 84033545,
                "is_from_mqtt": True,
                "param": "M106 P10 S0\n",
                "reason": "mqtt message verify failed",
                "result": "failed",
                "sequence_id": "0",
            }
        }
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payloads(
                payload, "", "", "", is_to_printer=False
            )
        assert any(
            "err_code=84033545" in r.getMessage()
            and "gcode_line" in r.getMessage()
            and "mqtt message verify failed" in r.getMessage()
            for r in caplog.records
        )

    def test_result_failed_without_err_code_logged(self, signing_mod, caplog):
        # "result": "failed" alone also marks a command failure.
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payloads(
                {"print": {"command": "set_fan", "result": "failed"}},
                "", "", "", is_to_printer=False,
            )
        assert any("set_fan" in r.getMessage() for r in caplog.records)

    def test_success_result_not_logged(self, signing_mod, caplog):
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payloads(
                {"print": {"command": "set_fan", "result": "ok"}},
                "", "", "", is_to_printer=False,
            )
        assert caplog.records == []

    def test_zero_errno_not_logged(self, signing_mod, caplog):
        payload = {"print": {"command": "set_fan", "errno": 0, "reason": ""}}
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payloads(
                payload, "", "", "", is_to_printer=False
            )
        assert caplog.records == []

    def test_non_print_errno_ignored(self, signing_mod, caplog):
        # 'errno' outside a print section (e.g. a status section) is not
        # a command error.
        with caplog.at_level("ERROR"):
            signing_mod.rewrite_payloads(
                {"mc_print": {"errno": 2}}, "", "", "", is_to_printer=False
            )
        assert caplog.records == []
