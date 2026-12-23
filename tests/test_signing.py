"""Tests for the payload rewriting and signing logic in signing.py."""

from __future__ import annotations

import pytest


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
        payload = {"get_version": {}}
        out = signing_mod._clear_signature_required_flags(payload)
        assert out == payload

    def test_original_not_mutated(self, signing_mod):
        payload = {"print": {"fun": "20000000"}}
        signing_mod._clear_signature_required_flags(payload)
        assert payload["print"]["fun"] == "20000000"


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

    def test_load_signing_key_rejects_garbage(self, signing_mod):
        with pytest.raises(Exception):
            signing_mod.load_signing_key("not a key")


# ---------------------------------------------------------------------------
# Signing
# ---------------------------------------------------------------------------


class TestMaybeSign:
    def test_print_payload_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        out = signing_mod.maybe_sign(
            {"print": {"command": "fan_speed_set"}}, cert_id, key
        )
        assert set(out) == {"header", "print"}
        assert out["header"]["sign_alg"] == "RSA_SHA256"
        assert out["header"]["sign_ver"] == "v1.0"
        assert out["header"]["cert_id"] == cert_id
        assert out["header"]["sign_string"]

    def test_non_print_payload_passthrough(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        key = signing_mod.load_signing_key(key_pem)
        cert_id = signing_mod.cert_id_from_pem(cert_pem)
        payload = {"get_version": {}}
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
            {"print": {"command": "fan_speed_set"}}, cert_pem, key_pem
        )
        assert "header" in out
        assert out["header"]["sign_string"]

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
# get_version injection
# ---------------------------------------------------------------------------


class TestInjectAppCertInstall:
    def test_injected_on_get_version(self, signing_mod):
        out = signing_mod._inject_app_cert_install(
            {"get_version": {}}, "CERT", "CRL"
        )
        assert out["security"]["command"] == "app_cert_install"
        assert out["security"]["app_cert"] == "CERT"
        assert out["security"]["crl"] == "CRL"

    def test_existing_security_not_clobbered(self, signing_mod):
        payload = {"get_version": {}, "security": {"command": "other"}}
        out = signing_mod._inject_app_cert_install(payload, "CERT", "CRL")
        assert out["security"] == {"command": "other"}

    def test_no_injection_without_crl(self, signing_mod):
        payload = {"get_version": {}}
        assert signing_mod._inject_app_cert_install(payload, "CERT", "") == payload


# ---------------------------------------------------------------------------
# rewrite_payload (end-to-end)
# ---------------------------------------------------------------------------


class TestRewritePayload:
    def test_status_push_flags_cleared_unsigned(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payload(
            {"print": {"fun": "3EC1AFFF9CFF", "state": "RUNNING"}},
            cert_pem,
            key_pem,
            "",
        )
        assert "header" not in out
        assert int(out["print"]["fun"], 16) & 0x20000000 == 0

    def test_command_payload_signed(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payload(
            {"print": {"command": "fan_speed_set", "speed": 5000}},
            cert_pem,
            key_pem,
            "",
        )
        assert "header" in out
        assert out["header"]["sign_string"]

    def test_command_payload_broken_cert_returns_none(self, signing_mod):
        assert (
            signing_mod.rewrite_payload(
                {"print": {"command": "gcode_line", "line": "M105"}},
                "broken",
                "",
                "",
                is_to_printer=True,
            )
            is None
        )

    def test_command_payload_missing_key_returns_none(self, signing_mod, rsa_material):
        cert_pem, _ = rsa_material
        assert (
            signing_mod.rewrite_payload(
                {"print": {"command": "fan_speed_set"}}, cert_pem, "", ""
            )
            is None
        )

    def test_received_command_payload_never_signed(self, signing_mod):
        # Even with valid material, payloads received from the printer
        # carrying a 'command' key are not signed.
        payload = {"print": {"command": "some_report"}}
        out = signing_mod.rewrite_payload(
            payload, "", "", "", is_to_printer=False
        )
        assert out == payload

    def test_received_command_payload_broken_material_ok(self, signing_mod):
        # Received payloads never touch signing material, so broken
        # material must not cause a failure.
        payload = {"print": {"command": "some_report", "flag3": 0x10}}
        out = signing_mod.rewrite_payload(
            payload, "broken", "broken", "", is_to_printer=False
        )
        assert out == {"print": {"command": "some_report", "flag3": 0}}

    def test_status_push_no_material_flags_cleared(self, signing_mod):
        out = signing_mod.rewrite_payload(
            {"print": {"fun": "20000000"}}, "", "", ""
        )
        assert out == {"print": {"fun": "0"}}

    def test_get_version_injection(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        out = signing_mod.rewrite_payload(
            {"get_version": {}}, cert_pem, key_pem, "CRL"
        )
        assert out["security"]["command"] == "app_cert_install"

    def test_non_dict_payload_returns_none(self, signing_mod, rsa_material):
        cert_pem, key_pem = rsa_material
        assert signing_mod.rewrite_payload("junk", cert_pem, key_pem, "") is None

    def test_passthrough_without_material(self, signing_mod):
        payload = {"foo": 1}
        assert signing_mod.rewrite_payload(payload, "", "", "") == payload
