import base64
import errno
import ipaddress
import logging
import multiprocessing
import os
import re
import warnings
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import (
    ExtendedKeyUsageOID,
    ExtensionOID,
    NameOID,
    SignatureAlgorithmOID,
)
from netmiko.base_connection import BaseConnection
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)
from paramiko import RSAKey
from paramiko.hostkeys import HostKeys

import aruba_cert_renewer as checker
import lifecycle_lock
import opnsense_client
from bounded_netmiko import SSHOutputLimitError
from bounded_paramiko import SSHBannerLimitError, SSHBinaryPacketLimitError
from secure_file import SecureFileError

FIXTURES_DIR = Path(__file__).parent / "fixtures"
KNOWN_HOSTS_FILE = FIXTURES_DIR / "known_hosts"
OBSERVED_EKU_OID = x509.ObjectIdentifier("1.3.6.1.5.5.8.2.2")


@pytest.mark.parametrize(
    ("error_type", "message"),
    [
        (SSHBannerLimitError, "SSH banner resource limit exceeded"),
        (SSHBinaryPacketLimitError, "SSH binary packet resource limit exceeded"),
    ],
)
def test_ssh_transport_overflow_is_pre_mutation_in_application_paths(
    monkeypatch, capsys, error_type, message
):
    switch = make_config()["switches"][0]
    calls = []

    def overflow(**kwargs):
        calls.append("connect")
        raise error_type(message)

    monkeypatch.setattr(checker, "ConnectHandler", overflow)
    monkeypatch.setattr(
        checker,
        "OPNsenseClient",
        lambda *args, **kwargs: pytest.fail("No OPNsense request is permitted"),
    )
    assert checker.check_switch(switch, "synthetic", "synthetic", 30) == "error"
    assert message in capsys.readouterr().out

    with pytest.raises(checker.RenewalPreflightError, match="SSH .* resource limit"):
        checker.renewal_preflight(switch, "synthetic", "synthetic")

    with pytest.raises(error_type):
        checker.generate_csr(
            switch, "synthetic", "synthetic", "webcert2027", make_csr_settings()
        )

    with pytest.raises(error_type):
        checker.retrieve_csr(
            switch, "synthetic", "synthetic", "webcert2027", make_csr_settings()
        )

    with pytest.raises(error_type):
        checker.sign_pending_csr(
            switch,
            "synthetic",
            "synthetic",
            "webcert2027",
            make_csr_settings(),
            {},
        )

    with pytest.raises(error_type):
        checker.install_pending_certificate(
            switch,
            "synthetic",
            "synthetic",
            "webcert2027",
            "synthetic",
            make_csr_settings(),
            365,
            synthetic_ca_snapshot(),
            digest="sha256",
        )

    with pytest.raises(checker.RenewalPreflightError):
        checker.renew_certificate(
            switch,
            "synthetic",
            "synthetic",
            make_csr_settings(),
            {},
            synthetic_ca_snapshot(),
        )

    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "webcert2026",
            "new_certificate_name": "webcert2027",
        },
    )
    with pytest.raises(checker.CSRGenerationPreAttemptError):
        checker.renew_certificate(
            switch,
            "synthetic",
            "synthetic",
            make_csr_settings(),
            {},
            synthetic_ca_snapshot(),
        )
    assert calls == ["connect"] * 8


def synthetic_ca_snapshot():
    return checker.VerificationCASnapshot(Path("public-ca.pem"), b"synthetic CA")


def fail_next_lock_close(patch):
    original_close = lifecycle_lock.os.close
    failed = False

    def close_then_fail_once(descriptor):
        nonlocal failed
        original_close(descriptor)
        if not failed:
            failed = True
            raise OSError("synthetic lifecycle close failure")

    patch.setattr(lifecycle_lock.os, "close", close_then_fail_once)


@pytest.fixture(autouse=True)
def lifecycle_store(monkeypatch, tmp_path):
    directory = tmp_path / "lifecycle"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(lifecycle_lock, "LIFECYCLE_DIRECTORY", str(directory))
    return directory


def test_known_hosts_fixture_is_valid_openssh():
    host_keys = HostKeys()
    host_keys.load(str(KNOWN_HOSTS_FILE))
    switch_keys = host_keys.lookup("switch.example.com")

    assert switch_keys is not None
    assert switch_keys["ssh-rsa"].get_name() == "ssh-rsa"


def write_config_file(config_file, contents):
    (config_file.parent / "known_hosts").write_text(
        KNOWN_HOSTS_FILE.read_text(encoding="ascii"),
        encoding="ascii",
    )
    config_file.write_text(
        '[ssh]\nknown_hosts_file = "known_hosts"\n\n' + contents,
        encoding="utf-8",
    )


def test_load_config_accepts_secure_regular_file(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text("[settings]\nwarning_days = 30\n", encoding="utf-8")
    config_file.chmod(0o600)

    assert checker.load_config(config_file) == {"settings": {"warning_days": 30}}


def test_load_config_accepts_empty_toml(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_bytes(b"")
    assert checker.load_config(config_file) == {}


def test_load_config_size_boundary_and_parser_order(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_bytes(b" " * checker.MAX_CONFIG_FILE_BYTES)
    assert checker.load_config(config_file) == {}

    config_file.write_bytes(b"invalid = [" + b" " * checker.MAX_CONFIG_FILE_BYTES)
    with pytest.raises(ValueError, match="exceeds") as raised:
        checker.load_config(config_file)
    assert "invalid =" not in str(raised.value)


def test_load_config_invalid_utf8_does_not_echo_contents(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_bytes(b'secret_marker = "private"\n\xff')
    with pytest.raises(ValueError, match="Invalid TOML or UTF-8") as raised:
        checker.load_config(config_file)
    assert "private" not in str(raised.value)


def test_load_config_parses_open_descriptor_after_path_replacement(
    monkeypatch, tmp_path
):
    config_file = tmp_path / "config.toml"
    config_file.write_bytes(b"answer = 1\n")
    replacement = tmp_path / "replacement.toml"
    replacement.write_bytes(b"answer = 2\n")
    original_open = checker.open_secure_file

    def replace_after_open(path, **kwargs):
        opened = original_open(path, **kwargs)
        replacement.replace(config_file)
        return opened

    monkeypatch.setattr(checker, "open_secure_file", replace_after_open)
    assert checker.load_config(config_file) == {"answer": 1}


@pytest.mark.parametrize(
    ("mode", "message"),
    [(0o620, "group-writable"), (0o602, "world-writable")],
)
def test_load_config_rejects_unsafe_write_permissions(tmp_path, mode, message):
    config_file = tmp_path / "config.toml"
    config_file.write_text("[settings]\nwarning_days = 30\n", encoding="utf-8")
    config_file.chmod(mode)

    with pytest.raises(ValueError, match=message):
        checker.load_config(config_file)


def test_load_config_rejects_symlink_and_non_regular_file(tmp_path):
    target = tmp_path / "target.toml"
    target.write_text("[settings]\nwarning_days = 30\n", encoding="utf-8")
    link = tmp_path / "config.toml"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="symbolic link"):
        checker.load_config(link)
    with pytest.raises(ValueError, match="not a regular file"):
        checker.load_config(tmp_path)


def test_load_config_still_reports_invalid_toml_after_metadata_validation(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text("invalid = [", encoding="utf-8")
    config_file.chmod(0o600)

    with pytest.raises(ValueError, match="Invalid TOML or UTF-8 in configuration file"):
        checker.load_config(config_file)


def make_config():
    return {
        "settings": {
            "warning_days": 30,
        },
        "ssh": {
            "known_hosts_file": str(KNOWN_HOSTS_FILE),
        },
        "switches": [
            {
                "name": "EXAMPLE-SWITCH",
                "host": "switch.example.com",
                "additional_sans": ["192.0.2.10"],
                "_ssh_known_hosts_file": KNOWN_HOSTS_FILE.resolve(),
            }
        ],
    }


def make_certificate_summary(
    expiration,
    name="webcert2026",
    profile="webprofile2026",
):
    return f"{name} Web {expiration:%Y/%m/%d} {profile}\n"


class FakeConnection:
    def __init__(self, version_output, certificate_output):
        self.version_output = version_output
        self.certificate_output = certificate_output

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def send_command(self, command):
        outputs = {
            "show version": self.version_output,
            "show crypto pki local-certificate summary": self.certificate_output,
        }

        return outputs[command]


def test_parse_aos_version():
    output = "Software revision : WC.16.11.0015"

    assert checker.parse_aos_version(output) == "WC.16.11.0015"


def test_parse_aos_version_returns_unknown():
    assert checker.parse_aos_version("No version here") == "Unknown"


def test_parse_web_certificate():
    output = "webcert2026 Web 2027/09/27 webprofile2026"

    certificates = checker.parse_web_certificates(output)

    assert certificates == [
        {
            "name": "webcert2026",
            "expiration": date(2027, 9, 27),
            "profile": "webprofile2026",
            "pending": False,
        }
    ]


def test_parse_pending_web_csr():
    output = "webcert2027 Web CSR webprofile2026"

    certificates = checker.parse_web_certificates(output)

    assert certificates == [
        {
            "name": "webcert2027",
            "expiration": None,
            "profile": "webprofile2026",
            "pending": True,
        }
    ]


def test_parse_web_certificates_returns_empty_list():
    assert checker.parse_web_certificates("No certificates") == []


def test_parse_multiple_web_certificates():
    output = "\n".join(
        [
            "webcert2026 Web 2027/09/27 webprofile2026",
            "webcert2027 Web 2028/09/27 webprofile2026",
        ]
    )

    certificates = checker.parse_web_certificates(output)

    assert len(certificates) == 2
    assert certificates[0]["name"] == "webcert2026"
    assert certificates[1]["name"] == "webcert2027"


def test_get_active_web_certificate():
    certificates = checker.parse_web_certificates(
        "webcert2026 Web 2027/09/27 webprofile2026"
    )

    assert checker.get_active_web_certificate(certificates)["name"] == "webcert2026"


def test_get_active_web_certificate_rejects_pending_csr():
    certificates = checker.parse_web_certificates(
        "\n".join(
            [
                "webcert2026 Web 2027/09/27 webprofile2026",
                "webcert2027 Web CSR webprofile2026",
            ]
        )
    )

    with pytest.raises(ValueError, match="pending Web CSR"):
        checker.get_active_web_certificate(certificates)


def test_get_active_web_certificate_rejects_no_installed_certificate():
    with pytest.raises(ValueError, match="installed Web certificate"):
        checker.get_active_web_certificate([])


def test_get_active_web_certificate_rejects_multiple_installed_certificates():
    certificates = checker.parse_web_certificates(
        "\n".join(
            [
                "webcert2026 Web 2027/09/27 webprofile2026",
                "webcert2027 Web 2028/09/27 webprofile2026",
            ]
        )
    )

    with pytest.raises(ValueError, match="2 installed Web certificates"):
        checker.get_active_web_certificate(certificates)


def test_certificate_name_exists_for_any_usage():
    output = "clientcert Client 2027/09/27 clientprofile\n"

    assert checker.certificate_name_exists(output, "clientcert")
    assert not checker.certificate_name_exists(output, "webcert2027")


def test_certificate_name_exists_is_case_insensitive():
    output = "WebCert2027 Web CSR webprofile2026\n"

    assert checker.certificate_name_exists(output, "webcert2027")


def test_validate_config():
    warning_days, switches = checker.validate_config(make_config())

    assert warning_days == 30
    assert len(switches) == 1
    assert switches[0]["name"] == "EXAMPLE-SWITCH"
    assert switches[0]["_ssh_known_hosts_file"] == KNOWN_HOSTS_FILE.resolve()


def test_known_hosts_file_resolves_relative_to_config(tmp_path):
    config_file = tmp_path / "deployment" / "config.toml"
    known_hosts_file = config_file.parent / "ssh" / "known_hosts"
    known_hosts_file.parent.mkdir(parents=True)
    known_hosts_file.write_text("switch.example.com ssh-rsa test\n", encoding="ascii")
    config = make_config()
    config["ssh"]["known_hosts_file"] = "ssh/known_hosts"

    _, switches = checker.validate_config(config, config_file)

    assert switches[0]["_ssh_known_hosts_file"] == known_hosts_file.resolve()


def test_known_hosts_file_accepts_absolute_path(tmp_path):
    known_hosts_file = tmp_path / "dedicated_known_hosts"
    known_hosts_file.write_text("switch.example.com ssh-rsa test\n", encoding="ascii")
    config = make_config()
    config["ssh"]["known_hosts_file"] = str(known_hosts_file)

    _, switches = checker.validate_config(config, tmp_path / "elsewhere/config.toml")

    assert switches[0]["_ssh_known_hosts_file"] == known_hosts_file.resolve()


def test_validate_config_requires_ssh_section():
    config = make_config()
    del config["ssh"]

    with pytest.raises(ValueError, match=r"\[ssh\].*required"):
        checker.validate_config(config)


@pytest.mark.parametrize("value", [None, "", "   ", 123])
def test_validate_config_requires_known_hosts_file(value):
    config = make_config()
    if value is None:
        del config["ssh"]["known_hosts_file"]
    else:
        config["ssh"]["known_hosts_file"] = value

    with pytest.raises(ValueError, match="ssh.known_hosts_file must be configured"):
        checker.validate_config(config)


def test_validate_config_rejects_missing_known_hosts_file(tmp_path):
    config = make_config()
    config["ssh"]["known_hosts_file"] = "missing"

    with pytest.raises(ValueError, match="ssh.known_hosts_file not found"):
        checker.validate_config(config, tmp_path / "config.toml")


def test_validate_config_rejects_non_regular_known_hosts_file(tmp_path):
    config = make_config()
    config["ssh"]["known_hosts_file"] = "known_hosts"
    (tmp_path / "known_hosts").mkdir()

    with pytest.raises(ValueError, match="not a regular file"):
        checker.validate_config(config, tmp_path / "config.toml")


@pytest.mark.parametrize(
    ("mode", "message"),
    [(0o620, "group-writable"), (0o602, "world-writable")],
)
def test_validate_config_rejects_writable_known_hosts_file(tmp_path, mode, message):
    config = make_config()
    known_hosts_file = tmp_path / "known_hosts"
    known_hosts_file.write_text("switch.example.com ssh-rsa test\n", encoding="ascii")
    known_hosts_file.chmod(mode)
    config["ssh"]["known_hosts_file"] = str(known_hosts_file)

    with pytest.raises(ValueError, match=message):
        checker.validate_config(config, tmp_path / "config.toml")


def test_validate_config_rejects_symlinked_known_hosts_file(tmp_path):
    config = make_config()
    target = tmp_path / "known_hosts.target"
    target.write_text("switch.example.com ssh-rsa test\n", encoding="ascii")
    link = tmp_path / "known_hosts"
    link.symlink_to(target)
    config["ssh"]["known_hosts_file"] = str(link)

    with pytest.raises(ValueError, match="symbolic link"):
        checker.validate_config(config, tmp_path / "config.toml")


def test_validate_config_rejects_unreadable_known_hosts_file(monkeypatch, tmp_path):
    config = make_config()
    known_hosts_file = tmp_path / "known_hosts"
    known_hosts_file.write_text("switch.example.com ssh-rsa test\n", encoding="ascii")
    config["ssh"]["known_hosts_file"] = str(known_hosts_file)

    def deny_known_hosts_open(*args, **kwargs):
        raise SecureFileError(
            f"ssh.known_hosts_file cannot be read: {known_hosts_file}"
        )

    monkeypatch.setattr(checker, "open_secure_file", deny_known_hosts_open)

    with pytest.raises(ValueError, match="cannot be read"):
        checker.validate_config(config, tmp_path / "config.toml")


@pytest.mark.parametrize(
    "warning_days",
    [
        -1,
        True,
        "30",
    ],
)
def test_validate_config_rejects_invalid_warning_days(warning_days):
    config = make_config()
    config["settings"]["warning_days"] = warning_days

    with pytest.raises(ValueError):
        checker.validate_config(config)


def test_validate_config_rejects_missing_switch_field():
    config = make_config()
    del config["switches"][0]["host"]

    with pytest.raises(ValueError, match="host"):
        checker.validate_config(config)


def test_validate_config_rejects_removed_fqdn_field():
    config = make_config()
    config["switches"][0]["fqdn"] = "old.example.com"

    with pytest.raises(ValueError, match="fqdn is no longer supported"):
        checker.validate_config(config)


@pytest.mark.parametrize("host", ["switch.example.com", "192.0.2.10", "2001:db8::10"])
def test_validate_config_accepts_dns_ipv4_and_ipv6_hosts(host):
    config = make_config()
    config["switches"][0] = {"name": "EXAMPLE-SWITCH", "host": host}

    _, switches = checker.validate_config(config)

    assert switches[0]["host"] == host
    assert switches[0]["additional_sans"] == []


def test_validate_config_accepts_optional_switch_fields():
    config = make_config()
    config["switches"][0].update(
        username="cert-renewer",
        password_file="secrets/switch-password",
    )

    _, switches = checker.validate_config(config)

    assert switches[0]["username"] == "cert-renewer"
    assert switches[0]["password_file"] == "secrets/switch-password"


def test_validate_config_rejects_literal_password_without_exposing_it():
    config = make_config()
    config["switches"][0]["password"] = "never-print-this"

    with pytest.raises(ValueError, match="password_file") as raised:
        checker.validate_config(config)

    assert "never-print-this" not in str(raised.value)


@pytest.mark.parametrize(
    "additional_sans",
    ["alias.example.com", ["alias.example.com", 123]],
)
def test_validate_config_requires_additional_sans_array_of_strings(additional_sans):
    config = make_config()
    config["switches"][0]["additional_sans"] = additional_sans

    with pytest.raises(ValueError, match="array of strings"):
        checker.validate_config(config)


@pytest.mark.parametrize(
    "identity",
    [
        "https://switch.example.com",
        "switch.example.com:443",
        "[2001:db8::10]",
        "*.example.com",
        "bad_name.example.com",
        "999.0.2.10",
        "2001:db8::gg",
        "switch.example.com/path",
        "switch.example.com\nreload",
        "",
    ],
)
def test_validate_config_rejects_malformed_host(identity):
    config = make_config()
    config["switches"][0]["host"] = identity

    with pytest.raises(ValueError, match="host"):
        checker.validate_config(config)


def test_validate_config_rejects_malformed_additional_san():
    config = make_config()
    config["switches"][0]["additional_sans"] = ["2001:db8::gg"]

    with pytest.raises(ValueError, match="additional_sans"):
        checker.validate_config(config)


def test_validate_config_bounds_additional_sans():
    config = make_config()
    config["switches"][0]["additional_sans"] = [
        f"alias-{index}.example.com" for index in range(checker.MAX_ADDITIONAL_SANS + 1)
    ]

    with pytest.raises(ValueError, match="cannot contain more"):
        checker.validate_config(config)


@pytest.mark.parametrize("username", ["", "   ", "user\nname", "user\x7fname"])
def test_validate_config_rejects_invalid_username(username):
    config = make_config()
    config["switches"][0]["username"] = username

    with pytest.raises(ValueError, match="username"):
        checker.validate_config(config)


def test_validate_config_rejects_duplicate_switch_names():
    config = make_config()
    config["switches"].append(
        {
            "name": "example-switch",
            "host": "192.0.2.11",
        }
    )

    with pytest.raises(ValueError, match="Duplicate switch name"):
        checker.validate_config(config)


def test_select_switches_is_case_insensitive():
    switches = make_config()["switches"]

    selected = checker.select_switches(switches, "example-switch")

    assert len(selected) == 1
    assert selected[0]["name"] == "EXAMPLE-SWITCH"


def test_select_switches_rejects_unknown_switch():
    switches = make_config()["switches"]

    with pytest.raises(ValueError, match="Switch not found"):
        checker.select_switches(switches, "DOES-NOT-EXIST")


@pytest.mark.parametrize(
    ("host", "dns_names", "ip_addresses"),
    [
        ("Switch.Example.COM", ["switch.example.com"], []),
        ("192.0.2.10", [], ["192.0.2.10"]),
        ("2001:0db8:0:0::10", [], ["2001:db8::10"]),
    ],
)
def test_certificate_identities_classify_and_canonicalize_host(
    host, dns_names, ip_addresses
):
    identities = checker.get_certificate_identities({"host": host})

    assert identities == {
        "common_name": dns_names[0] if dns_names else ip_addresses[0],
        "dns_names": dns_names,
        "ip_addresses": ip_addresses,
    }


def test_certificate_identities_mix_types_deduplicate_and_preserve_order():
    identities = checker.get_certificate_identities(
        {
            "host": "Switch.Example.COM",
            "additional_sans": [
                "192.0.2.10",
                "switch.example.com",
                "alias.example.com",
                "2001:0db8:0:0::10",
                "2001:db8::10",
            ],
        }
    )

    assert identities == {
        "common_name": "switch.example.com",
        "dns_names": ["switch.example.com", "alias.example.com"],
        "ip_addresses": ["192.0.2.10", "2001:db8::10"],
    }


def test_switch_credentials_prefer_switch_username_and_password_file(
    monkeypatch, tmp_path
):
    config_file = tmp_path / "config.toml"
    secret_file = tmp_path / "switch.secret"
    secret_file.write_bytes(b"  switch password  \n")
    monkeypatch.setenv("ARUBA_SSH_USERNAME", "global-user")
    monkeypatch.setenv("ARUBA_SSH_PASSWORD", "global-password")

    credentials = checker.get_switch_credentials(
        {
            "name": "EXAMPLE-SWITCH",
            "host": "switch.example.com",
            "username": "switch-user",
            "password_file": "switch.secret",
        },
        config_file,
    )

    assert credentials == ("switch-user", "  switch password  ")


def test_switch_credentials_use_global_environment_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("ARUBA_SSH_USERNAME", "global-user")
    monkeypatch.setenv("ARUBA_SSH_PASSWORD", "global-password")

    credentials = checker.get_switch_credentials(
        {"name": "EXAMPLE-SWITCH", "host": "switch.example.com"},
        tmp_path / "config.toml",
    )

    assert credentials == ("global-user", "global-password")


def test_switch_credentials_use_identified_interactive_prompts(monkeypatch, tmp_path):
    prompts = []
    monkeypatch.delenv("ARUBA_SSH_USERNAME", raising=False)
    monkeypatch.delenv("ARUBA_SSH_PASSWORD", raising=False)
    monkeypatch.setattr(
        "builtins.input", lambda prompt: prompts.append(prompt) or "prompt-user"
    )
    monkeypatch.setattr(
        checker.getpass,
        "getpass",
        lambda prompt: prompts.append(prompt) or "prompt-password",
    )

    credentials = checker.get_switch_credentials(
        {"name": "EXAMPLE-SWITCH", "host": "switch.example.com"},
        tmp_path / "config.toml",
    )

    assert credentials == ("prompt-user", "prompt-password")
    assert prompts == [
        "SSH username for EXAMPLE-SWITCH: ",
        "SSH password for EXAMPLE-SWITCH: ",
    ]


@pytest.mark.parametrize(
    ("contents", "expected"),
    [
        (b"password", "password"),
        (b"password\n", "password"),
        (b"password\r\n", "password"),
        (b" password ", " password "),
    ],
)
def test_read_password_file_accepts_one_bounded_line(tmp_path, contents, expected):
    secret_file = tmp_path / "secret"
    secret_file.write_bytes(contents)

    assert (
        checker.read_password_file(str(secret_file), tmp_path / "config.toml")
        == expected
    )


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        (b"", "empty"),
        (b"one\ntwo", "exactly one line"),
        (b"secret\x00value", "NUL"),
        (b"secret-\xff-value", "valid UTF-8"),
        (b"x" * (checker.MAX_PASSWORD_FILE_BYTES + 1), "exceeds"),
    ],
)
def test_read_password_file_rejects_unsafe_content_without_exposure(
    tmp_path, contents, message
):
    secret_file = tmp_path / "secret"
    secret_file.write_bytes(contents)

    with pytest.raises(ValueError, match=message) as raised:
        checker.read_password_file(str(secret_file), tmp_path / "config.toml")

    assert "secret" not in str(raised.value).replace(str(secret_file), "")
    assert raised.value.__cause__ is None


def test_read_password_file_rejects_missing_file_and_directory(tmp_path):
    with pytest.raises(ValueError, match="not found"):
        checker.read_password_file("missing", tmp_path / "config.toml")

    with pytest.raises(ValueError, match="not a regular file"):
        checker.read_password_file(str(tmp_path), tmp_path / "config.toml")


@pytest.mark.parametrize(
    ("mode", "message"),
    [(0o620, "group-writable"), (0o602, "world-writable")],
)
def test_read_password_file_rejects_unsafe_write_permissions(tmp_path, mode, message):
    secret_file = tmp_path / "secret"
    secret_file.write_bytes(b"credential-value")
    secret_file.chmod(mode)

    with pytest.raises(ValueError, match=message) as raised:
        checker.read_password_file(str(secret_file), tmp_path / "config.toml")

    assert "credential-value" not in str(raised.value)


def test_read_password_file_rejects_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"credential-value")
    link = tmp_path / "secret"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="symbolic link"):
        checker.read_password_file(str(link), tmp_path / "config.toml")


@pytest.mark.parametrize(
    "fields",
    [
        {"private_key_file": 1},
        {"private_key_file": " "},
        {"private_key_file": "a\nb"},
        {"private_key_file": "key", "password_file": "password"},
        {"private_key_passphrase_file": "passphrase"},
        {"private_key_file": "key", "private_key_passphrase_file": []},
        {"private_key_file": "key", "private_key_passphrase_file": "a\x00b"},
        {"private_key": "synthetic-inline-secret"},
        {"passphrase": "synthetic-inline-secret"},
        {"private_key_passphrase": "synthetic-inline-secret"},
    ],
)
def test_invalid_ssh_key_configuration(fields):
    config = make_config()
    config["switches"][0].update(fields)
    with pytest.raises(ValueError) as error:
        checker.validate_config(config)
    assert "synthetic-inline-secret" not in str(error.value)


@pytest.fixture(scope="module")
def ssh_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


@pytest.mark.parametrize(
    "key_format",
    [
        serialization.PrivateFormat.OpenSSH,
        serialization.PrivateFormat.PKCS8,
        serialization.PrivateFormat.TraditionalOpenSSL,
    ],
)
@pytest.mark.parametrize("encrypted", [False, True])
def test_key_file_credentials_are_authoritative(
    tmp_path, monkeypatch, ssh_rsa_key, key_format, encrypted
):
    encryption = serialization.NoEncryption()
    config = make_config()
    switch = config["switches"][0]
    switch["private_key_file"] = "key"
    if encrypted:
        encryption = serialization.BestAvailableEncryption(b" local test phrase ")
        passphrase_file = tmp_path / "phrase"
        passphrase_file.write_bytes(b" local test phrase \r\n")
        passphrase_file.chmod(0o400)
        switch["private_key_passphrase_file"] = str(passphrase_file)
    key_file = tmp_path / "key"
    key_file.write_bytes(
        ssh_rsa_key.private_bytes(serialization.Encoding.PEM, key_format, encryption)
    )
    key_file.chmod(0o400)
    monkeypatch.setenv("ARUBA_SSH_PASSWORD", "unused")
    monkeypatch.setenv("ARUBA_SSH_USERNAME", "test-user")
    monkeypatch.setattr(
        checker.getpass, "getpass", lambda *_: pytest.fail("password prompt")
    )
    _, switches = checker.validate_config(config)
    username, key = checker.get_switch_credentials(
        switches[0], tmp_path / "config.toml"
    )
    assert username == "test-user"
    assert (
        key.key.public_key().public_numbers()
        == ssh_rsa_key.public_key().public_numbers()
    )
    with checker.snapshot_known_hosts(switch) as snapshot:
        params = checker.get_device_parameters(switch, username, key, snapshot)
        assert params["pkey"] is key
        assert params["use_keys"] is params["allow_agent"] is False
        assert not {"passphrase", "key_file", "password", "secret"} & params.keys()
        with pytest.raises(ValueError, match="private key is required"):
            checker.get_device_parameters(switch, username, "wrong-method", snapshot)


@pytest.fixture
def key_switch(monkeypatch):
    monkeypatch.setenv("ARUBA_SSH_PASSWORD", "unused-test-password")
    monkeypatch.setattr(
        checker.getpass, "getpass", lambda *_: pytest.fail("password prompt")
    )
    return {"name": "test", "username": "test", "private_key_file": "key"}


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("missing", "could not be read"),
        ("unreadable", "could not be read"),
        ("directory", "regular file"),
        ("symlink", "symbolic link"),
        ("unsafe-mode", "group-writable"),
    ],
)
def test_key_file_open_fails_closed(tmp_path, monkeypatch, key_switch, case, message):
    path = tmp_path / "key"
    if case == "directory":
        path.mkdir()
    elif case == "symlink":
        path.symlink_to(tmp_path / "target")
    elif case == "unsafe-mode":
        path.touch()
        path.chmod(0o620)
    elif case == "unreadable":
        path.touch()

        def deny_open(*args, **kwargs):
            raise PermissionError

        monkeypatch.setattr(os, "open", deny_open)
    with pytest.raises(ValueError, match=message):
        checker.get_switch_credentials(key_switch, tmp_path / "config.toml")


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "one armored private key"),
        (b"synthetic-private-material", "one armored private key"),
        (b"x" * (checker.MAX_SSH_PRIVATE_KEY_BYTES + 1), "exceeds"),
    ],
    ids=["empty", "malformed", "over-limit"],
)
def test_invalid_key_contents(tmp_path, key_switch, data, message, caplog):
    (tmp_path / "key").write_bytes(data)
    with pytest.raises(ValueError, match=message) as error:
        checker.get_switch_credentials(key_switch, tmp_path / "config.toml")
    assert "synthetic-private-material" not in str(error.value) + caplog.text


def test_ambiguous_key_file(tmp_path, key_switch, ssh_rsa_key):
    key = ssh_rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.NoEncryption(),
    )
    (tmp_path / "key").write_bytes(key + key)
    with pytest.raises(ValueError, match="one armored private key"):
        checker.get_switch_credentials(key_switch, tmp_path / "config.toml")


@pytest.mark.parametrize("kind", ["ec", "small-rsa"])
def test_unsupported_ssh_signing_key(tmp_path, key_switch, kind):
    key = (
        ec.generate_private_key(ec.SECP256R1())
        if kind == "ec"
        else rsa.generate_private_key(public_exponent=65537, key_size=1024)
    )
    (tmp_path / "key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(ValueError, match="RSA private key of at least 2048 bits"):
        checker.get_switch_credentials(key_switch, tmp_path / "config.toml")


@pytest.mark.parametrize(
    ("configured", "phrase", "message"),
    [
        (False, None, "decoded or decrypted"),
        (True, None, "could not be read"),
        (True, b"wrong-synthetic-phrase", "decoded or decrypted"),
        (True, b"synthetic-passphrase\nextra", "exactly one line"),
    ],
)
def test_encrypted_key_requires_correct_passphrase(
    tmp_path, key_switch, ssh_rsa_key, caplog, configured, phrase, message
):
    pem = ssh_rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.OpenSSH,
        serialization.BestAvailableEncryption(b"synthetic-passphrase"),
    )
    (tmp_path / "key").write_bytes(pem)
    if configured:
        key_switch["private_key_passphrase_file"] = "phrase"
    if phrase is not None:
        (tmp_path / "phrase").write_bytes(phrase)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(ValueError, match=message) as error:
        checker.get_switch_credentials(key_switch, tmp_path / "config.toml")
    diagnostic = str(error.value) + caplog.text
    for value in (
        "synthetic-passphrase",
        "wrong-synthetic-phrase",
        pem.splitlines()[1].decode(),
    ):
        assert value not in diagnostic


def test_device_parameters_require_dedicated_strict_known_hosts():
    switch = make_config()["switches"][0]

    with checker.snapshot_known_hosts(switch) as snapshot:
        device = checker.get_device_parameters(switch, "username", "password", snapshot)

    assert device["host"] == "switch.example.com"
    assert device["ssh_strict"] is True
    assert device["system_host_keys"] is False
    assert device["alt_host_keys"] is True
    assert device["alt_key_file"] == str(snapshot)
    assert device["alt_key_file"] != str(KNOWN_HOSTS_FILE.resolve())


def test_device_parameters_disable_only_required_legacy_ssh_algorithms():
    switch = make_config()["switches"][0]
    expected = {
        category: list(algorithms)
        for category, algorithms in checker.SSH_DISABLED_ALGORITHMS.items()
    }
    canonical_snapshot = {
        category: tuple(algorithms)
        for category, algorithms in checker.SSH_DISABLED_ALGORITHMS.items()
    }

    with checker.snapshot_known_hosts(switch) as snapshot:
        first_disabled = checker.get_device_parameters(
            switch, "username", "password", snapshot
        )["disabled_algorithms"]
        second_disabled = checker.get_device_parameters(
            switch, "username", "password", snapshot
        )["disabled_algorithms"]

    assert first_disabled == expected
    assert isinstance(first_disabled, dict)
    assert first_disabled is not checker.SSH_DISABLED_ALGORITHMS
    assert first_disabled is not second_disabled
    for category in expected:
        assert isinstance(first_disabled[category], list)
        assert first_disabled[category] is not second_disabled[category]

    assert set(first_disabled["ciphers"]) == {
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "3des-cbc",
    }
    assert set(first_disabled["macs"]) == {
        "hmac-sha1",
        "hmac-sha1-96",
        "hmac-md5",
        "hmac-md5-96",
    }
    assert set(first_disabled["kex"]) == {
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group1-sha1",
    }
    assert first_disabled["keys"] == ["ssh-rsa"]
    assert first_disabled["pubkeys"] == ["ssh-rsa"]

    all_disabled = {
        algorithm for values in first_disabled.values() for algorithm in values
    }
    assert "rsa-sha2-256" not in all_disabled
    assert "rsa-sha2-512" not in all_disabled
    assert "aes256-ctr" not in all_disabled
    assert "hmac-sha2-256" not in all_disabled
    assert "ecdh-sha2-nistp256" not in all_disabled
    assert "diffie-hellman-group-exchange-sha256" not in all_disabled

    first_disabled["ciphers"].append("test-only-cipher")
    first_disabled["keys"].clear()
    first_disabled["test-only-category"] = ["test-only-algorithm"]

    assert second_disabled == expected
    assert {
        category: tuple(algorithms)
        for category, algorithms in checker.SSH_DISABLED_ALGORITHMS.items()
    } == canonical_snapshot


def test_snapshot_revalidates_known_hosts_before_connection(tmp_path):
    known_hosts_file = tmp_path / "known_hosts"
    known_hosts_file.write_text("switch.example.com ssh-rsa test\n", encoding="ascii")
    known_hosts_file.chmod(0o620)
    switch = make_config()["switches"][0]
    switch["_ssh_known_hosts_file"] = known_hosts_file

    with (
        pytest.raises(ValueError, match="group-writable"),
        checker.snapshot_known_hosts(switch),
    ):
        pass


def test_unvalidated_switch_cannot_construct_device_parameters():
    switch = {"name": "EXAMPLE-SWITCH", "host": "switch.example.com"}

    with (
        pytest.raises(ValueError, match="known_hosts configuration was not validated"),
        checker.snapshot_known_hosts(switch),
    ):
        pass


def test_extra_ssh_settings_cannot_disable_strict_verification():
    config = make_config()
    config["ssh"].update(
        ssh_strict=False,
        system_host_keys=True,
        alt_host_keys=False,
    )
    _, switches = checker.validate_config(config)

    with checker.snapshot_known_hosts(switches[0]) as snapshot:
        device = checker.get_device_parameters(
            switches[0], "username", "password", snapshot
        )

    assert device["ssh_strict"] is True
    assert device["system_host_keys"] is False
    assert device["alt_host_keys"] is True


@pytest.mark.parametrize(
    "connection_path",
    ["monitor", "preflight", "generate", "retrieve", "install"],
)
@pytest.mark.parametrize("use_key", [False, True])
def test_every_aruba_connection_path_uses_common_device_parameters(
    monkeypatch, connection_path, use_key, ssh_rsa_key
):
    calls = []

    def stop_at_device_parameters(switch, username, password, snapshot):
        assert Path(snapshot).is_file()
        calls.append((switch, username, password))
        raise RuntimeError("common device parameters reached")

    monkeypatch.setattr(checker, "get_device_parameters", stop_at_device_parameters)
    switch = make_config()["switches"][0]

    if use_key:
        switch["private_key_file"] = "client-key"
    credential = RSAKey(key=ssh_rsa_key) if use_key else "password"

    if connection_path == "monitor":
        assert checker.check_switch(switch, "username", credential, 30) == "error"
    else:
        expected_error = (
            "SSH operation failed before certificate installation was attempted"
            if connection_path == "install"
            else "common device parameters reached"
        )
        with pytest.raises((RuntimeError, ValueError), match=expected_error):
            if connection_path == "preflight":
                checker.renewal_preflight(switch, "username", credential)
            elif connection_path == "generate":
                checker.generate_csr(
                    switch,
                    "username",
                    credential,
                    "webcert2027",
                    make_csr_settings(),
                )
            elif connection_path == "retrieve":
                checker.retrieve_csr(
                    switch,
                    "username",
                    credential,
                    "webcert2027",
                    make_csr_settings(),
                )
            else:
                checker.install_pending_certificate(
                    switch,
                    "username",
                    credential,
                    "webcert2027",
                    "unused certificate",
                    make_csr_settings(),
                    397,
                    synthetic_ca_snapshot(),
                    digest="sha256",
                )

    assert calls == [(switch, "username", credential)]


def test_known_hosts_snapshot_size_boundary(tmp_path):
    source = tmp_path / "known_hosts"
    switch = make_config()["switches"][0]
    switch["_ssh_known_hosts_file"] = source
    source.write_bytes(b"A" * checker.MAX_KNOWN_HOSTS_FILE_BYTES)

    with checker.snapshot_known_hosts(switch) as snapshot:
        assert snapshot.read_bytes() == b"A" * checker.MAX_KNOWN_HOSTS_FILE_BYTES
        assert snapshot.stat().st_mode & 0o777 == 0o600
        assert snapshot.parent.stat().st_mode & 0o777 == 0o700
    assert not snapshot.exists()
    assert not snapshot.parent.exists()

    source.write_bytes(b"A" * (checker.MAX_KNOWN_HOSTS_FILE_BYTES + 1))
    with (
        pytest.raises(ValueError, match="exceeds"),
        checker.snapshot_known_hosts(switch),
    ):
        pytest.fail("Oversized source reached connection setup")


@pytest.mark.parametrize("case", ["missing", "symlink", "directory", "fifo", "unsafe"])
def test_known_hosts_snapshot_rejects_unsafe_source(tmp_path, case):
    source = tmp_path / "known_hosts"
    switch = make_config()["switches"][0]
    switch["_ssh_known_hosts_file"] = source
    if case == "symlink":
        target = tmp_path / "target"
        target.write_bytes(b"key")
        source.symlink_to(target)
    elif case == "directory":
        source.mkdir()
    elif case == "fifo":
        os.mkfifo(source)
    elif case == "unsafe":
        source.write_bytes(b"key")
        source.chmod(0o620)
    with pytest.raises(ValueError), checker.snapshot_known_hosts(switch):
        pytest.fail("Unsafe source reached connection setup")


def test_known_hosts_snapshot_rejects_untrusted_owner(monkeypatch, tmp_path):
    if os.geteuid() == 0:
        pytest.skip("Root ownership is intentionally trusted")
    source = tmp_path / "known_hosts"
    source.write_bytes(b"synthetic key")
    switch = make_config()["switches"][0]
    switch["_ssh_known_hosts_file"] = source
    monkeypatch.setattr(os, "geteuid", lambda: -1)
    with (
        pytest.raises(ValueError, match="untrusted owner"),
        checker.snapshot_known_hosts(switch),
    ):
        pytest.fail("Untrusted owner reached connection setup")


def test_ssh_connection_uses_captured_key_after_source_replacement(
    monkeypatch, tmp_path
):
    source = tmp_path / "known_hosts"
    trusted = KNOWN_HOSTS_FILE.read_bytes()
    source.write_bytes(trusted)
    switch = make_config()["switches"][0]
    switch["_ssh_known_hosts_file"] = source
    captured = []

    class Connection:
        def __enter__(self):
            snapshot = captured[0]
            assert snapshot.is_file()
            assert snapshot.read_bytes() == trusted
            assert source.read_bytes() == b"untrusted replacement\n"
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            assert captured[0].is_file()

    def connect_handler(**device):
        snapshot = Path(device["alt_key_file"])
        assert snapshot != source
        assert device["ssh_strict"] is True
        assert device["system_host_keys"] is False
        assert device["alt_host_keys"] is True
        assert snapshot.stat().st_mode & 0o777 == 0o600
        captured.append(snapshot)
        replacement = tmp_path / "replacement"
        replacement.write_bytes(b"untrusted replacement\n")
        replacement.replace(source)
        return Connection()

    monkeypatch.setattr(checker, "ConnectHandler", connect_handler)
    with checker.ssh_connection(switch, "username", "password"):
        assert captured[0].is_file()
    assert not captured[0].exists()


def test_each_ssh_connection_captures_current_source(tmp_path):
    source = tmp_path / "known_hosts"
    switch = make_config()["switches"][0]
    switch["_ssh_known_hosts_file"] = source
    source.write_bytes(b"first key\n")
    with checker.snapshot_known_hosts(switch) as first:
        assert first.read_bytes() == b"first key\n"
    source.write_bytes(b"second key\n")
    with checker.snapshot_known_hosts(switch) as second:
        assert second.read_bytes() == b"second key\n"
    assert first != second


def test_snapshot_setup_failure_does_not_start_ssh(monkeypatch):
    switch = make_config()["switches"][0]

    def fail_setup(*args, **kwargs):
        raise OSError("synthetic temp directory failure")

    monkeypatch.setattr(checker.tempfile, "mkdtemp", fail_setup)
    monkeypatch.setattr(
        checker,
        "ConnectHandler",
        lambda **kwargs: pytest.fail("SSH started after snapshot setup failure"),
    )
    with (
        pytest.raises(OSError, match="synthetic temp directory failure"),
        checker.ssh_connection(switch, "username", "password"),
    ):
        pass


@pytest.mark.parametrize("operation", ["--generate-csr", "--retrieve-csr"])
def test_explicit_csr_snapshot_setup_failure_is_cli_error(
    monkeypatch, capsys, operation
):
    def fail_setup(*args, **kwargs):
        raise OSError("synthetic temp directory failure\nunsafe")

    def unexpected_connection(**kwargs):
        pytest.fail("SSH connection or device mutation started after snapshot failure")

    monkeypatch.setattr(checker.tempfile, "mkdtemp", fail_setup)
    monkeypatch.setattr(checker, "ConnectHandler", unexpected_connection)
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    args = SimpleNamespace(
        config=Path("config.toml"),
        renew=False,
        install_certificate=False,
        sign_csr=False,
        generate_csr=operation == "--generate-csr",
        retrieve_csr=operation == "--retrieve-csr",
        certificate_name="webcert2027",
        csr_output=None,
    )

    result = checker.run_explicit_operation(
        args,
        make_config()["switches"],
        make_csr_settings(),
        None,
        None,
        None,
    )

    output = capsys.readouterr()
    assert result == checker.EXIT_ERROR
    assert output.out == ""
    assert output.err == "Error: synthetic temp directory failure\\nunsafe\n"
    assert "pending CSR" not in output.err
    assert "ambiguous" not in output.err


def test_ssh_snapshot_cleanup_preserves_primary_error(monkeypatch):
    switch = make_config()["switches"][0]
    original_rmtree = checker.shutil.rmtree

    def cleanup_then_fail(path):
        original_rmtree(path)
        raise OSError("synthetic cleanup failure")

    monkeypatch.setattr(checker.shutil, "rmtree", cleanup_then_fail)
    with (
        pytest.raises(
            checker.CertificateInstallationAttemptError, match="installation attempted"
        ),
        checker.snapshot_known_hosts(switch),
    ):
        raise checker.CertificateInstallationAttemptError("installation attempted")

    with (
        pytest.raises(ValueError, match="snapshot could not be removed"),
        checker.snapshot_known_hosts(switch),
    ):
        pass


def test_ssh_snapshot_removed_after_connection_failure(monkeypatch):
    switch = make_config()["switches"][0]
    snapshots = []

    def connection_failure(**device):
        snapshots.append(Path(device["alt_key_file"]))
        assert snapshots[0].is_file()
        raise NetmikoTimeoutException("synthetic SSH timeout")

    monkeypatch.setattr(checker, "ConnectHandler", connection_failure)
    with (
        pytest.raises(NetmikoTimeoutException),
        checker.ssh_connection(switch, "username", "password"),
    ):
        pass
    assert not snapshots[0].exists()


class HostKeyFailureConnection:
    def __enter__(self):
        raise NetmikoTimeoutException("SSH host key rejected")

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def send_command(self, *args, **kwargs):
        pytest.fail("No Aruba command may run after SSH host-key failure")


def test_ssh_host_key_failure_runs_no_aruba_commands(monkeypatch):
    monkeypatch.setattr(
        checker,
        "ConnectHandler",
        lambda **kwargs: HostKeyFailureConnection(),
    )

    with pytest.raises(ValueError, match="SSH connection timed out"):
        checker.retrieve_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )


@pytest.mark.parametrize("operation", ["sign", "renew"])
def test_ssh_failure_does_not_reach_opnsense(monkeypatch, operation):
    monkeypatch.setattr(
        checker,
        "ConnectHandler",
        lambda **kwargs: HostKeyFailureConnection(),
    )
    monkeypatch.setattr(
        checker,
        "OPNsenseClient",
        lambda *args, **kwargs: pytest.fail("OPNsense must not be contacted"),
    )
    switch = make_config()["switches"][0]

    if operation == "sign":
        with pytest.raises(ValueError, match="SSH connection timed out"):
            checker.sign_pending_csr(
                switch,
                "username",
                "password",
                "webcert2027",
                make_csr_settings(),
                make_opnsense_settings(),
            )
    else:
        with pytest.raises(checker.RenewalPreflightError, match="timed out"):
            checker.renew_certificate(
                switch,
                "username",
                "password",
                make_csr_settings(),
                make_opnsense_settings(),
                synthetic_ca_snapshot(),
            )


@pytest.mark.parametrize(
    ("results", "expected"),
    [
        (["ok"], checker.EXIT_OK),
        (["ok", "renewal_due"], checker.EXIT_WARNING),
        (["expired"], checker.EXIT_WARNING),
        (["ok", "error"], checker.EXIT_ERROR),
    ],
)
def test_get_exit_code(results, expected):
    assert checker.get_exit_code(results) == expected


@pytest.mark.parametrize(
    ("days_remaining", "expected"),
    [
        (31, "ok"),
        (30, "renewal_due"),
        (-1, "expired"),
    ],
)
def test_check_switch_certificate_status(
    monkeypatch,
    days_remaining,
    expected,
):
    expiration = date.today() + timedelta(days=days_remaining)

    connection = FakeConnection(
        version_output="Software revision : WC.16.11.0015",
        certificate_output=make_certificate_summary(expiration),
    )

    monkeypatch.setattr(
        checker,
        "ConnectHandler",
        lambda **kwargs: connection,
    )

    switch = make_config()["switches"][0]

    result = checker.check_switch(
        switch,
        "username",
        "password",
        warning_days=30,
    )

    assert result == expected


def test_check_switch_rejects_multiple_web_certificates(monkeypatch):
    expiration = date.today() + timedelta(days=365)

    certificate_output = make_certificate_summary(
        expiration, name="webcert2026"
    ) + make_certificate_summary(expiration, name="webcert2027")

    connection = FakeConnection(
        version_output="Software revision : WC.16.11.0015",
        certificate_output=certificate_output,
    )

    monkeypatch.setattr(
        checker,
        "ConnectHandler",
        lambda **kwargs: connection,
    )

    switch = make_config()["switches"][0]

    result = checker.check_switch(
        switch,
        "username",
        "password",
        warning_days=30,
    )

    assert result == "error"


def test_check_switch_rejects_pending_web_csr(monkeypatch):
    expiration = date.today() + timedelta(days=365)
    certificate_output = make_certificate_summary(expiration)
    certificate_output += "webcert2027 Web CSR webprofile2026\n"
    connection = FakeConnection(
        version_output="Software revision : WC.16.11.0015",
        certificate_output=certificate_output,
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    result = checker.check_switch(
        make_config()["switches"][0],
        "username",
        "password",
        warning_days=30,
    )

    assert result == "error"


def test_operator_output_escapes_configured_and_device_controls(monkeypatch, capsys):
    expiration = date.today() + timedelta(days=365)
    connection = FakeConnection(
        version_output="Software revision : WC.16.11.0015",
        certificate_output=make_certificate_summary(
            expiration,
            name="webcert\x1b[31mFAKE",
            profile="profile\x7fFAKE",
        ),
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    switch = make_config()["switches"][0]
    switch["name"] = "SWITCH\x1b[2JFAKE"

    assert checker.check_switch(switch, "username", "password", 30) == "ok"

    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "\x7f" not in output
    assert r"SWITCH\x1b[2JFAKE" in output
    assert r"webcert\x1b[31mFAKE" in output
    assert r"profile\x7fFAKE" in output
    display_name = r"SWITCH\x1b[2JFAKE"
    assert f"{display_name}\n{'-' * len(display_name)}\n" in output


def test_operator_error_output_stays_on_one_safe_logical_line(monkeypatch, capsys):
    class FailingConnection:
        def __enter__(self):
            raise RuntimeError("bad\nStatus: OK\x1b[31m")

        def __exit__(self, exc_type, exc_value, traceback):
            return False

    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: FailingConnection())

    assert (
        checker.check_switch(make_config()["switches"][0], "username", "password", 30)
        == "error"
    )

    output = capsys.readouterr().out
    assert "bad\nStatus: OK\x1b[31m" not in output
    assert r"Reason:           bad\nStatus: OK\x1b[31m" in output


def test_terminal_sanitizer_preserves_printable_unicode_and_escapes_c0_c1():
    assert checker.sanitize_terminal_text("Normal café 日本語") == "Normal café 日本語"
    assert checker.sanitize_terminal_text("a\0\t\n\r\x1b\x7f\x80\x9fb") == (
        r"a\x00\t\n\r\x1b\x7f\x80\x9fb"
    )


def test_debug_log_formatter_escapes_controls_after_formatting():
    formatter = checker.SanitizingFormatter("%(levelname)s %(name)s: %(message)s")
    record = logging.LogRecord(
        "netmiko",
        logging.DEBUG,
        __file__,
        1,
        "remote %s",
        ("value\x1b[2J\nforged",),
        None,
    )

    formatted = formatter.format(record)

    assert "\x1b" not in formatted
    assert "\n" not in formatted
    assert formatted == r"DEBUG netmiko: remote value\x1b[2J\nforged"


def test_deliberate_pem_csr_stdout_is_not_sanitized(capsys):
    csr_pem = make_test_csr()

    checker.write_or_print_csr(csr_pem, None)

    assert capsys.readouterr().out == csr_pem


def test_format_run_timestamp_requires_timezone_aware_time():
    with pytest.raises(ValueError, match="timezone-aware"):
        checker.format_run_timestamp(datetime(2026, 9, 9, 22, 30, 3))


def test_monitoring_prints_distinct_local_start_and_completion_times(
    monkeypatch, capsys
):
    local_timezone = timezone(timedelta(hours=1), "BST")
    times = iter(
        (
            datetime(2026, 9, 9, 22, 30, 3, tzinfo=local_timezone),
            datetime(2026, 9, 9, 22, 30, 5, tzinfo=local_timezone),
        )
    )
    monkeypatch.setattr(checker, "get_local_time", lambda: next(times))
    monkeypatch.setattr(checker.sys, "argv", ["aruba_cert_renewer.py"])
    monkeypatch.setattr(checker, "load_config", lambda config_file: make_config())
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("username", "password"),
    )

    def check(switch, *args):
        checker.print_switch_heading(switch)
        checker.print_terminal("Status:           OK")
        return "ok"

    monkeypatch.setattr(checker, "check_switch", check)

    assert checker.main() == checker.EXIT_OK

    output = capsys.readouterr().out
    assert output.startswith(
        "Aruba certificate check\n"
        "=======================\n"
        "Check started:    2026-09-09 22:30:03 BST\n"
    )
    assert output.index("Check started:") < output.index("EXAMPLE-SWITCH")
    assert "Switches checked: 1" in output
    assert "OK:               1" in output
    assert "Errors:           0" in output
    assert output.endswith("Check completed:  2026-09-09 22:30:05 BST\n")


def test_monitoring_resolves_credentials_for_each_switch(monkeypatch, tmp_path):
    (tmp_path / "a.secret").write_text("password-a\n", encoding="utf-8")
    (tmp_path / "b.secret").write_text("password-b\n", encoding="utf-8")
    config_file = tmp_path / "config.toml"
    write_config_file(
        config_file,
        """
[[switches]]
name = "SWITCH-A"
host = "switch-a.example.com"
username = "user-a"
password_file = "a.secret"

[[switches]]
name = "SWITCH-B"
host = "switch-b.example.com"
username = "user-b"
password_file = "b.secret"
""".strip(),
    )
    calls = []
    monkeypatch.setattr(
        checker.sys, "argv", ["aruba_cert_renewer.py", "--config", str(config_file)]
    )
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda switch, username, password, warning_days: (
            calls.append((switch["name"], username, password)) or "ok"
        ),
    )

    assert checker.main() == checker.EXIT_OK
    assert calls == [
        ("SWITCH-A", "user-a", "password-a"),
        ("SWITCH-B", "user-b", "password-b"),
    ]


def test_monitoring_reports_one_switch_credential_failure_and_continues(
    monkeypatch, tmp_path, capsys
):
    (tmp_path / "b.secret").write_text("password-b\n", encoding="utf-8")
    config_file = tmp_path / "config.toml"
    write_config_file(
        config_file,
        """
[[switches]]
name = "SWITCH-A"
host = "switch-a.example.com"
username = "user-a"
password_file = "missing.secret"

[[switches]]
name = "SWITCH-B"
host = "switch-b.example.com"
username = "user-b"
password_file = "b.secret"
""".strip(),
    )
    calls = []
    monkeypatch.setattr(
        checker.sys, "argv", ["aruba_cert_renewer.py", "--config", str(config_file)]
    )
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda switch, *args: calls.append(switch["name"]) or "ok",
    )

    assert checker.main() == checker.EXIT_ERROR
    assert calls == ["SWITCH-B"]
    assert "SWITCH-A" in capsys.readouterr().out


def test_unknown_switch_fails_before_credentials(
    monkeypatch,
    tmp_path,
):
    config_file = tmp_path / "config.toml"

    write_config_file(
        config_file,
        """
[settings]
warning_days = 30

[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
additional_sans = ["192.0.2.10"]
""".strip(),
    )

    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--switch",
            "DOES-NOT-EXIST",
        ],
    )

    def unexpected_credentials_request(*args):
        pytest.fail("Credentials should not be requested")

    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        unexpected_credentials_request,
    )

    assert checker.main() == checker.EXIT_ERROR


def test_missing_ssh_config_fails_before_credentials_or_connection(
    monkeypatch, tmp_path
):
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        """
[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
""".strip(),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        ["aruba_cert_renewer.py", "--config", str(config_file)],
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )
    monkeypatch.setattr(
        checker,
        "ConnectHandler",
        lambda **kwargs: pytest.fail("SSH should not be attempted"),
    )

    assert checker.main() == checker.EXIT_ERROR


@pytest.mark.parametrize(
    "argv",
    [
        ["aruba_cert_renewer.py", "--generate-csr", "--certificate-name", "newcert"],
        ["aruba_cert_renewer.py", "--generate-csr", "--switch", "EXAMPLE-SWITCH"],
        ["aruba_cert_renewer.py", "--retrieve-csr", "--certificate-name", "newcert"],
        ["aruba_cert_renewer.py", "--retrieve-csr", "--switch", "EXAMPLE-SWITCH"],
    ],
)
def test_csr_operations_require_arguments_before_credentials(monkeypatch, argv):
    monkeypatch.setattr(checker.sys, "argv", argv)

    def unexpected_credentials_request(*args):
        pytest.fail("Credentials should not be requested")

    monkeypatch.setattr(
        checker, "get_switch_credentials", unexpected_credentials_request
    )

    assert checker.main() == checker.EXIT_ERROR


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("certificate_name", "webcert2027"),
        ("csr_output", "request.pem"),
    ],
)
def test_csr_only_options_require_generate_csr(field, value):
    args = SimpleNamespace(
        generate_csr=False,
        retrieve_csr=False,
        sign_csr=False,
        switch_name=None,
        certificate_name=None,
        csr_output=None,
        certificate_output=None,
    )
    setattr(args, field, value)

    with pytest.raises(ValueError, match="requires --generate-csr"):
        checker.validate_cli_args(args)


def test_generate_and_retrieve_csr_are_mutually_exclusive():
    args = SimpleNamespace(
        generate_csr=True,
        retrieve_csr=True,
        sign_csr=False,
        switch_name="EXAMPLE-SWITCH",
        certificate_name="webcert2027",
        csr_output=None,
        certificate_output=None,
    )

    with pytest.raises(ValueError, match="mutually exclusive"):
        checker.validate_cli_args(args)


def test_mutually_exclusive_csr_operations_fail_before_credentials(monkeypatch):
    calls = []
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--generate-csr",
            "--retrieve-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: calls.append("credentials"),
    )

    assert checker.main() == checker.EXIT_ERROR
    assert calls == []


def test_generate_csr_main_writes_validated_pem(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    output_file = tmp_path / "request.pem"
    write_config_file(
        config_file,
        """
[settings]
warning_days = 30

[csr]
organization = "Example Organization"
organizational_unit = "Infrastructure"
locality = "Example City"
state = "Example State"
country = "GB"
key_type = "rsa"
key_size = 2048

[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
additional_sans = ["192.0.2.10"]
""".strip(),
    )
    argv = [
        "aruba_cert_renewer.py",
        "--config",
        str(config_file),
        "--generate-csr",
        "--switch",
        "EXAMPLE-SWITCH",
        "--certificate-name",
        "webcert2027",
        "--csr-output",
        str(output_file),
    ]
    csr_pem = make_test_csr()
    credential_calls = []
    monkeypatch.setattr(checker.sys, "argv", argv)
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: credential_calls.append(args) or ("username", "password"),
    )
    monkeypatch.setattr(checker, "generate_csr", lambda *args, **kwargs: csr_pem)

    assert checker.main() == checker.EXIT_OK
    assert len(credential_calls) == 1
    assert output_file.read_text(encoding="ascii") == csr_pem


def test_retrieve_csr_main_writes_validated_pem(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    output_file = tmp_path / "request.pem"
    write_config_file(
        config_file,
        """
[csr]
organization = "Example Organization"
organizational_unit = "Infrastructure"
locality = "Example City"
state = "Example State"
country = "GB"
key_type = "rsa"
key_size = 2048

[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
additional_sans = ["192.0.2.10"]
""".strip(),
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--retrieve-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--csr-output",
            str(output_file),
        ],
    )
    csr_pem = make_test_csr()
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    monkeypatch.setattr(checker, "retrieve_csr", lambda *args, **kwargs: csr_pem)

    def unexpected_generation(*args, **kwargs):
        pytest.fail("generate_csr must not be called during retrieval")

    monkeypatch.setattr(checker, "generate_csr", unexpected_generation)

    assert checker.main() == checker.EXIT_OK
    assert output_file.read_text(encoding="ascii") == csr_pem


@pytest.mark.parametrize("operation", ["--generate-csr", "--retrieve-csr"])
def test_existing_csr_output_fails_before_credentials_or_ssh(
    monkeypatch, tmp_path, operation
):
    output_file = tmp_path / "request.pem"
    output_file.write_text("existing CSR", encoding="ascii")
    calls = []
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(tmp_path / "not-needed.toml"),
            operation,
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--csr-output",
            str(output_file),
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: calls.append("credentials"),
    )
    monkeypatch.setattr(
        checker,
        "generate_csr",
        lambda *args, **kwargs: calls.append("generate_csr"),
    )
    monkeypatch.setattr(
        checker,
        "retrieve_csr",
        lambda *args, **kwargs: calls.append("retrieve_csr"),
    )

    assert checker.main() == checker.EXIT_ERROR
    assert calls == []
    assert output_file.read_text(encoding="ascii") == "existing CSR"


def test_generate_csr_config_validation_fails_before_credentials(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    write_config_file(
        config_file,
        """
[csr]
organization = "Example; reload"
organizational_unit = "Infrastructure"
locality = "Example City"
state = "Example State"
country = "GB"
key_type = "rsa"
key_size = 2048

[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
additional_sans = ["192.0.2.10"]
""".strip(),
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--generate-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
        ],
    )

    def unexpected_credentials_request(*args):
        pytest.fail("Credentials should not be requested")

    monkeypatch.setattr(
        checker, "get_switch_credentials", unexpected_credentials_request
    )

    assert checker.main() == checker.EXIT_ERROR


def make_csr_settings():
    return {
        "organization": "Example Organization",
        "organizational_unit": "Infrastructure",
        "locality": "Example City",
        "state": "Example State",
        "country": "GB",
        "key_type": "rsa",
        "key_size": 2048,
    }


def make_test_csr(
    common_name="switch.example.com",
    organization="Example Organization",
    organizational_unit="Infrastructure",
    locality="Example City",
    state="Example State",
    country="GB",
    key_size=2048,
    key_type="rsa",
    signature_hash=None,
):
    if signature_hash is None:
        signature_hash = hashes.SHA256()

    if key_type == "rsa":
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
        )
    else:
        key = ec.generate_private_key(ec.SECP256R1())

    common_names = common_name if isinstance(common_name, list) else [common_name]
    subject = x509.Name(
        [
            *[x509.NameAttribute(NameOID.COMMON_NAME, value) for value in common_names],
            x509.NameAttribute(
                NameOID.ORGANIZATION_NAME,
                organization,
            ),
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME,
                organizational_unit,
            ),
            x509.NameAttribute(
                NameOID.LOCALITY_NAME,
                locality,
            ),
            x509.NameAttribute(
                NameOID.STATE_OR_PROVINCE_NAME,
                state,
            ),
            x509.NameAttribute(
                NameOID.COUNTRY_NAME,
                country,
            ),
        ]
    )

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(
            key,
            signature_hash,
        )
    )

    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


class FakeCSRConnection:
    def __init__(
        self,
        csr_pem,
        summary_output=("webcert2026 Web 2027/09/27 webprofile2026\n"),
        generation_error=None,
        config_mode_error=None,
        exit_config_mode_error=None,
    ):
        self.csr_pem = csr_pem
        self.summary_output = summary_output
        self.generation_error = generation_error
        self.config_mode_error = config_mode_error
        self.exit_config_mode_error = exit_config_mode_error
        self.commands = []
        self.entered_config_mode = False
        self.exited_config_mode = False
        self.timing_kwargs = None
        self.retrieval_kwargs = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def send_command(self, command, **kwargs):
        self.commands.append(command)

        if command == "show crypto pki local-certificate summary":
            return self.summary_output

        self.retrieval_kwargs = kwargs
        return f"Certificate request:\n{self.csr_pem}"

    def config_mode(self):
        self.entered_config_mode = True
        if self.config_mode_error:
            raise self.config_mode_error

    def send_command_timing(self, command, **kwargs):
        self.commands.append(command)
        self.timing_kwargs = kwargs

        if self.generation_error:
            raise self.generation_error

        return "Generating RSA key and certificate request"

    def exit_config_mode(self):
        self.exited_config_mode = True
        if self.exit_config_mode_error:
            raise self.exit_config_mode_error


def test_get_csr_settings():
    config = make_config()
    config["csr"] = make_csr_settings()

    assert checker.get_csr_settings(config) == make_csr_settings()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("organization", ""),
        ("organizational_unit", "Infrastructure; reload"),
        ("locality", "Example\nCity"),
        ("state", 'Example "State"'),
        ("country", "gb"),
        ("country", "GBR"),
        ("key_type", "ecdsa"),
        ("key_size", 4096),
    ],
)
def test_get_csr_settings_rejects_invalid_values(field, value):
    config = make_config()
    config["csr"] = make_csr_settings()
    config["csr"][field] = value

    with pytest.raises(ValueError, match=f"csr.{field}"):
        checker.get_csr_settings(config)


def test_get_csr_settings_rejects_missing_field():
    config = make_config()
    config["csr"] = make_csr_settings()
    del config["csr"]["organization"]

    with pytest.raises(ValueError, match="csr.organization"):
        checker.get_csr_settings(config)


def test_build_csr_command():
    switch = make_config()["switches"][0]

    command = checker.build_csr_command(
        switch,
        "webcert2027",
        "webprofile2026",
        make_csr_settings(),
    )

    assert command == (
        "crypto pki create-csr "
        "certificate-name webcert2027 "
        "ta-profile webprofile2026 "
        "usage web "
        "key-type rsa "
        "key-size 2048 "
        "subject "
        "common-name switch.example.com "
        'org "Example Organization" '
        "org-unit Infrastructure "
        'locality "Example City" '
        'state "Example State" '
        "country GB"
    )


@pytest.mark.parametrize("host", ["switch.example.com", "192.0.2.10", "2001:db8::10"])
def test_build_csr_command_uses_host_as_common_name(host):
    switch = {"name": "EXAMPLE-SWITCH", "host": host}

    command = checker.build_csr_command(
        switch,
        "webcert2027",
        "webprofile2026",
        make_csr_settings(),
    )

    assert f"common-name {host} " in command


@pytest.mark.parametrize(
    "certificate_name",
    [
        "webcert;reload",
        "webcert\nreload",
        'webcert"bad',
        "",
    ],
)
def test_build_csr_command_rejects_unsafe_certificate_name(certificate_name):
    switch = make_config()["switches"][0]

    with pytest.raises(ValueError):
        checker.build_csr_command(
            switch,
            certificate_name,
            "webprofile2026",
            make_csr_settings(),
        )


@pytest.mark.parametrize(
    "ta_profile",
    ["webprofile;reload", "webprofile\nreload", 'webprofile"bad', ""],
)
def test_build_csr_command_rejects_unsafe_ta_profile(ta_profile):
    with pytest.raises(ValueError, match="TA profile"):
        checker.build_csr_command(
            make_config()["switches"][0],
            "webcert2027",
            ta_profile,
            make_csr_settings(),
        )


@pytest.mark.parametrize(
    "host",
    [
        "switch.example.com; reload",
        "switch.example.com\nreload",
        'bad"host',
        "bad_host.example.com",
        "-switch.example.com",
    ],
)
def test_build_csr_command_rejects_unsafe_host(host):
    switch = make_config()["switches"][0]
    switch["host"] = host

    with pytest.raises(ValueError, match="switch identity"):
        checker.build_csr_command(
            switch,
            "webcert2027",
            "webprofile2026",
            make_csr_settings(),
        )


def test_build_csr_command_revalidates_subject_settings():
    settings = make_csr_settings()
    settings["organization"] = "Example; reload"

    with pytest.raises(ValueError, match="csr.organization"):
        checker.build_csr_command(
            make_config()["switches"][0],
            "webcert2027",
            "webprofile2026",
            settings,
        )


def test_generate_csr_uses_active_ta_profile_and_retrieves_new_name(
    monkeypatch, capsys
):
    connection = FakeCSRConnection(make_test_csr())
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    csr_pem = checker.generate_csr(
        make_config()["switches"][0],
        "username",
        "password",
        "webcert2027",
        make_csr_settings(),
    )

    assert csr_pem == connection.csr_pem
    generation_command = connection.commands[1]
    assert "certificate-name webcert2027" in generation_command
    assert "ta-profile webprofile2026" in generation_command
    assert connection.commands[2] == ("show crypto pki local-certificate webcert2027")
    assert connection.timing_kwargs["read_timeout"] == 120
    assert connection.retrieval_kwargs["read_timeout"] == 30
    assert connection.entered_config_mode
    assert connection.exited_config_mode
    output = capsys.readouterr().out
    assert "Current active Web certificate: webcert2026" in output
    assert "Discovered TA profile: webprofile2026" in output
    assert "Requested new certificate name: webcert2027" in output
    assert "Generating CSR..." in output
    assert "crypto pki create-csr" not in output


def test_generate_csr_sends_no_save_install_or_delete_commands(monkeypatch):
    connection = FakeCSRConnection(make_test_csr())
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    checker.generate_csr(
        make_config()["switches"][0],
        "username",
        "password",
        "webcert2027",
        make_csr_settings(),
    )

    commands = "\n".join(connection.commands).casefold()
    assert "write memory" not in commands
    assert "install" not in commands
    assert "delete" not in commands
    assert "clear" not in commands


def test_generate_csr_rejects_active_certificate_name_collision(monkeypatch):
    connection = FakeCSRConnection(make_test_csr())
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="must differ"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2026",
            make_csr_settings(),
        )

    assert not connection.entered_config_mode


def test_generate_csr_rejects_existing_non_web_certificate_name(monkeypatch):
    summary = "\n".join(
        [
            "webcert2026 Web 2027/09/27 webprofile2026",
            "clientcert Client 2027/09/27 clientprofile",
        ]
    )
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="already exists"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "clientcert",
            make_csr_settings(),
        )

    assert not connection.entered_config_mode


def test_generate_csr_rejects_pending_csr_before_config_mode(monkeypatch):
    summary = "\n".join(
        [
            "webcert2026 Web 2027/09/27 webprofile2026",
            "webcert2027 Web CSR webprofile2026",
        ]
    )
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="pending Web CSR"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2028",
            make_csr_settings(),
        )

    assert not connection.entered_config_mode


def test_generate_csr_classifies_runtime_error_after_attempt_and_exits_config_mode(
    monkeypatch,
):
    connection = FakeCSRConnection(
        make_test_csr(),
        generation_error=RuntimeError("generation failed"),
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.CSRGenerationError, match="pending CSR may remain"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )

    assert connection.exited_config_mode


def test_generate_csr_classifies_oserror_from_send_after_attempt(monkeypatch):
    connection = FakeCSRConnection(
        make_test_csr(),
        generation_error=OSError("channel failed"),
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.CSRGenerationError, match="pending CSR may remain"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )

    assert connection.exited_config_mode


@pytest.mark.parametrize(
    "exit_error",
    [OSError("channel failed"), RuntimeError("transport failed")],
    ids=["oserror", "runtimeerror"],
)
def test_generate_csr_classifies_config_exit_error_after_attempt(
    monkeypatch, exit_error
):
    connection = FakeCSRConnection(
        make_test_csr(),
        exit_config_mode_error=exit_error,
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.CSRGenerationError, match="pending CSR may remain"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )

    assert connection.commands[1].startswith("crypto pki create-csr")
    assert connection.exited_config_mode


@pytest.mark.parametrize(
    "pre_attempt_error",
    [OSError("config mode failed"), RuntimeError("config mode failed")],
    ids=["oserror", "runtimeerror"],
)
def test_generate_csr_preserves_errors_before_attempt(monkeypatch, pre_attempt_error):
    connection = FakeCSRConnection(
        make_test_csr(),
        config_mode_error=pre_attempt_error,
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(type(pre_attempt_error), match="config mode failed") as raised:
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )

    assert not isinstance(raised.value, checker.CSRGenerationError)
    assert connection.commands == ["show crypto pki local-certificate summary"]
    assert not connection.exited_config_mode


def test_generate_csr_reports_post_creation_validation_failure(monkeypatch):
    connection = FakeCSRConnection(make_test_csr(common_name="wrong.example.com"))
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.CSRGenerationError, match="pending CSR was not removed"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )


@pytest.mark.parametrize(
    ("exception", "message"),
    [
        (NetmikoAuthenticationException("denied"), "authentication failed"),
        (NetmikoTimeoutException("timeout"), "connection timed out"),
    ],
)
def test_generate_csr_translates_expected_connection_errors(
    monkeypatch, exception, message
):
    def fail_connection(**kwargs):
        raise exception

    monkeypatch.setattr(checker, "ConnectHandler", fail_connection)

    with pytest.raises(ValueError, match=message):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )


def test_generate_csr_warns_if_timeout_follows_creation_attempt(monkeypatch):
    connection = FakeCSRConnection(
        make_test_csr(),
        generation_error=NetmikoTimeoutException("timeout"),
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.CSRGenerationError, match="pending CSR may remain"):
        checker.generate_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )


def test_retrieve_csr_finds_and_validates_requested_pending_web_csr(monkeypatch):
    summary = "\n".join(
        [
            "webcert2026 Web 2027/09/27 webprofile2026",
            "webcert2027 Web CSR webprofile2026",
        ]
    )
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    csr_pem = checker.retrieve_csr(
        make_config()["switches"][0],
        "username",
        "password",
        "webcert2027",
        make_csr_settings(),
    )

    assert csr_pem == connection.csr_pem
    assert connection.commands == [
        "show crypto pki local-certificate summary",
        "show crypto pki local-certificate webcert2027",
    ]
    assert connection.retrieval_kwargs["read_timeout"] == 30
    assert not connection.entered_config_mode
    assert not connection.exited_config_mode
    assert connection.timing_kwargs is None


def test_retrieve_csr_sends_only_read_only_show_commands(monkeypatch):
    summary = "webcert2027 Web CSR webprofile2026\n"
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    checker.retrieve_csr(
        make_config()["switches"][0],
        "username",
        "password",
        "webcert2027",
        make_csr_settings(),
    )

    commands = "\n".join(connection.commands).casefold()
    assert all(command.startswith("show ") for command in connection.commands)
    assert "write memory" not in commands
    assert "install" not in commands
    assert "delete" not in commands
    assert "clear" not in commands
    assert "create-csr" not in commands


def test_retrieve_csr_rejects_installed_web_certificate(monkeypatch):
    summary = "webcert2027 Web 2028/09/27 webprofile2026\n"
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="installed; expected a pending CSR"):
        checker.retrieve_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )

    assert connection.commands == ["show crypto pki local-certificate summary"]
    assert not connection.entered_config_mode


def test_retrieve_csr_rejects_non_web_pending_certificate(monkeypatch):
    summary = "webcert2027 Client CSR webprofile2026\n"
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="usage Client; expected Web"):
        checker.retrieve_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )

    assert connection.commands == ["show crypto pki local-certificate summary"]


def test_retrieve_csr_rejects_wrong_certificate_name(monkeypatch):
    summary = "othercert Web CSR webprofile2026\n"
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="not found"):
        checker.retrieve_csr(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            make_csr_settings(),
        )

    assert connection.commands == ["show crypto pki local-certificate summary"]


def test_write_or_print_csr_uses_exclusive_file_creation(tmp_path):
    output_file = tmp_path / "request.pem"
    csr_pem = make_test_csr()

    checker.write_or_print_csr(csr_pem, output_file)

    assert output_file.read_text(encoding="ascii") == csr_pem

    with pytest.raises(FileExistsError):
        checker.write_or_print_csr("replacement", output_file)

    assert output_file.read_text(encoding="ascii") == csr_pem


def test_extract_csr_pem():
    csr_pem = make_test_csr()

    output = f"""
Generating certificate request...

{csr_pem}
HOUSE-SWITCH(config)#
"""

    assert checker.extract_csr_pem(output) == csr_pem


def test_extract_csr_pem_rejects_missing_csr():
    with pytest.raises(ValueError, match="Could not find"):
        checker.extract_csr_pem("No CSR here")


def test_validate_csr_pem():
    switch = make_config()["switches"][0]

    csr = checker.validate_csr_pem(
        make_test_csr(),
        switch,
        make_csr_settings(),
    )

    assert csr.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256
    assert csr.public_key().key_size == 2048


def test_explicit_verification_accepts_rsa_sha1_when_property_reports_false():
    csr_pem = (FIXTURES_DIR / "rsa_sha1_csr.pem").read_text(encoding="ascii")
    parsed_csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))

    assert not parsed_csr.is_signature_valid

    csr = checker.validate_csr_pem(
        csr_pem,
        make_config()["switches"][0],
        make_csr_settings(),
    )

    assert csr.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA1


def test_validate_csr_pem_rejects_unsupported_rsa_signature_algorithm():
    with pytest.raises(ValueError, match="Unsupported CSR signature algorithm"):
        checker.validate_csr_pem(
            make_test_csr(signature_hash=hashes.SHA384()),
            make_config()["switches"][0],
            make_csr_settings(),
        )


def test_validate_csr_pem_rejects_wrong_common_name():
    switch = make_config()["switches"][0]

    with pytest.raises(ValueError, match="common name"):
        checker.validate_csr_pem(
            make_test_csr(common_name="wrong.example.com"),
            switch,
            make_csr_settings(),
        )


def test_validate_csr_pem_rejects_multiple_common_names():
    with pytest.raises(ValueError, match="exactly one common name"):
        checker.validate_csr_pem(
            make_test_csr(common_name=["switch.example.com", "other.example.com"]),
            make_config()["switches"][0],
            make_csr_settings(),
        )


@pytest.mark.parametrize(
    ("keyword", "value", "message"),
    [
        ("organization", "Wrong Organization", "organization"),
        ("organizational_unit", "Wrong Unit", "organizational unit"),
        ("locality", "Wrong City", "locality"),
        ("state", "Wrong State", "state"),
        ("country", "US", "country"),
    ],
)
def test_validate_csr_pem_rejects_wrong_subject(keyword, value, message):
    with pytest.raises(ValueError, match=message):
        checker.validate_csr_pem(
            make_test_csr(**{keyword: value}),
            make_config()["switches"][0],
            make_csr_settings(),
        )


def test_validate_csr_pem_rejects_wrong_rsa_key_size():
    with pytest.raises(ValueError, match="RSA key size is 1024"):
        checker.validate_csr_pem(
            make_test_csr(key_size=1024),
            make_config()["switches"][0],
            make_csr_settings(),
        )


def test_validate_csr_pem_rejects_non_rsa_key():
    with pytest.raises(ValueError, match="does not contain an RSA"):
        checker.validate_csr_pem(
            make_test_csr(key_type="ec"),
            make_config()["switches"][0],
            make_csr_settings(),
        )


def test_validate_csr_pem_rejects_invalid_signature():
    csr = x509.load_pem_x509_csr(make_test_csr().encode("ascii"))
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 1
    invalid_pem = (
        "-----BEGIN CERTIFICATE REQUEST-----\n"
        + base64.encodebytes(bytes(der)).decode("ascii")
        + "-----END CERTIFICATE REQUEST-----\n"
    )

    with pytest.raises(ValueError, match="signature is invalid"):
        checker.validate_csr_pem(
            invalid_pem,
            make_config()["switches"][0],
            make_csr_settings(),
        )


def make_policy_csr(*, attributes=(), extensions=(), subject=None):
    if subject is None:
        subject = [
            (NameOID.COMMON_NAME, "switch.example.com"),
            (NameOID.ORGANIZATION_NAME, "Example Organization"),
            (NameOID.ORGANIZATIONAL_UNIT_NAME, "Infrastructure"),
            (NameOID.LOCALITY_NAME, "Example City"),
            (NameOID.STATE_OR_PROVINCE_NAME, "Example State"),
            (NameOID.COUNTRY_NAME, "GB"),
        ]
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name(
            [x509.NameAttribute(oid, value, _validate=False) for oid, value in subject]
        )
    )
    for oid, value in attributes:
        builder = builder.add_attribute(oid, value)
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return (
        builder.sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode("ascii")
    )


@pytest.mark.parametrize(
    ("parser", "limit"),
    [
        (checker.parse_aos_version, checker.MAX_SHOW_VERSION_OUTPUT_BYTES),
        (checker.parse_web_certificates, checker.MAX_CERTIFICATE_SUMMARY_OUTPUT_BYTES),
    ],
)
def test_f09d_monitoring_parser_byte_boundaries(parser, limit):
    parser("x" * limit)
    with pytest.raises(ValueError, match="exceeds") as raised:
        parser("x" * (limit - 1) + "é")
    assert "x" * 100 not in str(raised.value)


@pytest.mark.parametrize("oversized_field", ["version", "summary"])
def test_f09d_monitoring_rejects_oversize_before_parsers(
    monkeypatch, capsys, oversized_field
):
    version = "Software revision : WC.16.11.0015"
    summary = make_certificate_summary(date.today() + timedelta(days=365))
    if oversized_field == "version":
        version = "MARKER" * 3000
        monkeypatch.setattr(
            checker, "parse_aos_version", lambda *_: pytest.fail("parsed version")
        )
    else:
        summary = "MARKER" * 12000
        monkeypatch.setattr(
            checker, "parse_web_certificates", lambda *_: pytest.fail("parsed summary")
        )
    connection = FakeConnection(version, summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    assert checker.check_switch(make_config()["switches"][0], "u", "p", 30) == "error"
    output = capsys.readouterr().out
    assert "Status:           ERROR" in output
    assert "MARKER" not in output


@pytest.mark.parametrize(
    "scanner",
    [
        lambda text: checker.certificate_name_exists(text, "newcert"),
        lambda text: checker.get_certificate_summary_entry(text, "newcert"),
    ],
)
def test_f09d_summary_rejected_before_name_regex(scanner):
    with pytest.raises(ValueError, match="certificate summary output exceeds"):
        scanner("SECRET" * 12000)


def test_f09d_csr_pem_bound_precedes_crypto_parse(monkeypatch):
    parsed = []

    def parse(*args):
        parsed.append(args)
        raise ValueError("synthetic malformed CSR")

    monkeypatch.setattr(checker.x509, "load_pem_x509_csr", parse)
    with pytest.raises(ValueError, match="Returned CSR is not valid PEM"):
        checker.validate_csr_pem(
            "A" * checker.MAX_CSR_PEM_BYTES,
            make_config()["switches"][0],
            make_csr_settings(),
        )
    assert len(parsed) == 1
    with pytest.raises(ValueError, match="CSR PEM output exceeds"):
        checker.validate_csr_pem(
            "A" * (checker.MAX_CSR_PEM_BYTES + 1),
            make_config()["switches"][0],
            make_csr_settings(),
        )
    assert len(parsed) == 1


def test_f09d_csr_detail_bound_precedes_extraction_and_preserves_read_only(monkeypatch):
    class Connection:
        def send_command(self, *args, **kwargs):
            return "MARKER" * 14000

    monkeypatch.setattr(checker, "extract_csr_pem", lambda *_: pytest.fail("extracted"))
    with pytest.raises(ValueError, match="CSR detail output exceeds") as raised:
        checker.retrieve_and_validate_csr(
            Connection(), make_config()["switches"][0], "newcert", make_csr_settings()
        )
    assert "MARKER" not in str(raised.value)


def test_f09d_create_output_rejection_is_post_attempt(monkeypatch):
    connection = FakeCSRConnection(make_test_csr())
    connection.send_command_timing = lambda *args, **kwargs: "MARKER" * 14000
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    with pytest.raises(
        checker.CSRGenerationError, match="pending CSR may remain"
    ) as raised:
        checker.generate_csr(
            make_config()["switches"][0], "u", "p", "newcert", make_csr_settings()
        )
    assert connection.exited_config_mode
    assert "MARKER" not in str(raised.value)


def test_f09d_create_and_detail_exact_boundaries_are_accepted(monkeypatch):
    connection = FakeCSRConnection(make_test_csr())
    connection.send_command_timing = lambda *a, **k: (
        "X" * checker.MAX_CSR_CREATE_OUTPUT_BYTES
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    assert (
        checker.generate_csr(
            make_config()["switches"][0], "u", "p", "newcert", make_csr_settings()
        )
        == connection.csr_pem
    )

    class DetailConnection:
        def send_command(self, *args, **kwargs):
            tail = connection.csr_pem
            return "X" * (checker.MAX_CSR_DETAIL_OUTPUT_BYTES - len(tail)) + tail

    assert (
        checker.retrieve_and_validate_csr(
            DetailConnection(),
            make_config()["switches"][0],
            "newcert",
            make_csr_settings(),
        )
        == connection.csr_pem
    )


def test_f09e_budget_includes_echo_prompt_and_framing():
    class Connection:
        base_prompt = "switch#"

        @contextmanager
        def read_budget(self, limit):
            self.limit = limit
            yield

        def send_command(self, command):
            return "ok"

    connection = Connection()
    assert checker._send_command(connection, "show version", 100) == "ok"
    assert connection.limit == 100 + len("show version") + len("switch#") + 4096


def test_f09e_plain_netmiko_connection_fails_closed():
    connection = BaseConnection.__new__(BaseConnection)
    with pytest.raises(RuntimeError, match="Bounded SSH channel is required"):
        checker._send_command(connection, "show version", 100)


def test_f09e_monitoring_overflow_reports_error(monkeypatch, capsys):
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def send_command(self, *args, **kwargs):
            raise SSHOutputLimitError("SSH read budget exceeded")

    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: Connection())
    assert checker.check_switch(make_config()["switches"][0], "u", "p", 30) == "error"
    assert "SSH read budget exceeded" in capsys.readouterr().out


def test_f09e_explicit_retrieve_overflow_is_value_error(monkeypatch):
    connection = FakeCSRConnection(
        make_test_csr(), summary_output="newcert Web CSR webprofile2026\n"
    )

    def overflow(*args, **kwargs):
        raise SSHOutputLimitError("SSH read budget exceeded")

    connection.send_command = overflow
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    with pytest.raises(ValueError, match="SSH read budget exceeded"):
        checker.retrieve_csr(
            make_config()["switches"][0], "u", "p", "newcert", make_csr_settings()
        )


def test_f09e_preinstall_summary_overflow_is_pre_attempt():
    connection = FakeInstallConnection(make_test_csr())

    def overflow(*args, **kwargs):
        raise SSHOutputLimitError("SSH read budget exceeded")

    connection.send_command = overflow
    with pytest.raises(SSHOutputLimitError):
        checker.install_signed_certificate(
            connection, "webcert2027", "PUBLIC CERT", "webprofile2026"
        )
    assert not connection.entered_config_mode


@pytest.mark.parametrize("stage", ["summary", "config", "create", "detail"])
@pytest.mark.parametrize("error_type", [SSHOutputLimitError, SSHBinaryPacketLimitError])
def test_f09e_csr_overflow_keeps_attempt_classification(monkeypatch, stage, error_type):
    connection = FakeCSRConnection(make_test_csr())
    connection.poisoned = False

    def overflow(*args, **kwargs):
        connection.poisoned = True
        raise error_type("SSH transport resource limit exceeded")

    if stage == "summary":
        connection.send_command = overflow
    elif stage == "config":
        connection.config_mode = overflow
    elif stage == "create":
        connection.send_command_timing = overflow
    else:
        original = connection.send_command

        def detail(command, **kwargs):
            if command != "show crypto pki local-certificate summary":
                return overflow()
            return original(command, **kwargs)

        connection.send_command = detail
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    expected = (
        error_type if stage in ("summary", "config") else checker.CSRGenerationError
    )
    with pytest.raises(expected):
        checker.generate_csr(
            make_config()["switches"][0], "u", "p", "newcert", make_csr_settings()
        )
    assert connection.exited_config_mode == (stage == "detail")


@pytest.mark.parametrize(
    "stage", ["paste", "replacement", "confirmation", "post_summary", "detail"]
)
@pytest.mark.parametrize("error_type", [SSHOutputLimitError, SSHBinaryPacketLimitError])
def test_f09e_install_overflow_keeps_ambiguous_state(stage, error_type):
    connection = FakeInstallConnection(make_test_csr())
    connection.summary_calls = 1
    connection.poisoned = False

    def overflow(*args, **kwargs):
        connection.poisoned = True
        raise error_type("SSH transport resource limit exceeded")

    if stage in ("paste", "confirmation"):
        original = connection.send_command_timing

        def timing(command, **kwargs):
            if (stage == "paste" and command.startswith("crypto pki install")) or (
                stage == "confirmation" and command == "y"
            ):
                return overflow()
            return original(command, **kwargs)

        connection.send_command_timing = timing
    elif stage == "replacement":
        connection.read_channel_timing = overflow
    else:
        original = connection.send_command

        def command(command, **kwargs):
            post_summary = (
                stage == "post_summary"
                and command == "show crypto pki local-certificate summary"
                and connection.summary_calls >= 2
            )
            named_detail = (
                stage == "detail"
                and command == "show crypto pki local-certificate webcert2027"
                and connection.summary_calls >= 3
            )
            if post_summary or named_detail:
                connection.commands.append(command)
                return overflow()
            return original(command, **kwargs)

        connection.send_command = command
    with pytest.raises(
        checker.CertificateInstallationAttemptError, match="may already have changed"
    ):
        checker.install_signed_certificate(
            connection, "webcert2027", "PUBLIC CERT", "webprofile2026"
        )
    assert connection.exited_config_mode == (stage in ("post_summary", "detail"))
    if stage == "detail":
        assert connection.summary_calls == 3
        assert (
            connection.commands[-1] == "show crypto pki local-certificate webcert2027"
        )


@pytest.mark.parametrize("error_type", [SSHOutputLimitError, SSHBinaryPacketLimitError])
def test_f09e_install_exit_overflow_keeps_ambiguous_state(error_type):
    connection = FakeInstallConnection(make_test_csr())
    connection.summary_calls = 1

    def overflow():
        connection.poisoned = True
        raise error_type("SSH transport resource limit exceeded")

    connection.exit_config_mode = overflow
    with pytest.raises(
        checker.CertificateInstallationAttemptError,
        match="config mode could not be exited",
    ):
        checker.install_signed_certificate(
            connection, "webcert2027", "PUBLIC CERT", "webprofile2026"
        )


def test_f09d_csr_debug_suppression_restores_on_success_and_exception(
    monkeypatch, caplog
):
    logger = logging.getLogger("netmiko")
    previous_level = logger.level
    logger.setLevel(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="netmiko")
    original_disable = logging.root.manager.disable

    class Connection:
        def send_command(self, *args, **kwargs):
            logger.debug("PRIVATE_CSR_MARKER")
            raise RuntimeError("synthetic read failure")

    try:
        with pytest.raises(RuntimeError):
            checker.retrieve_and_validate_csr(
                Connection(),
                make_config()["switches"][0],
                "newcert",
                make_csr_settings(),
            )
        assert logging.root.manager.disable == original_disable
        logger.debug("ordinary diagnostics")
        assert "PRIVATE_CSR_MARKER" not in caplog.text
        assert "ordinary diagnostics" in caplog.text
    finally:
        logger.setLevel(previous_level)


def test_f09d_retrieve_debug_marker_is_suppressed_on_success(caplog):
    logger = logging.getLogger("netmiko")
    previous_level = logger.level
    previous_disable = logging.root.manager.disable
    logger.setLevel(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="netmiko")

    class Connection:
        def send_command(self, *args, **kwargs):
            logger.debug("PRIVATE_DETAIL_CSR_MARKER")
            return make_test_csr()

    try:
        checker.retrieve_and_validate_csr(
            Connection(), make_config()["switches"][0], "newcert", make_csr_settings()
        )
        assert logging.root.manager.disable == previous_disable
        assert "PRIVATE_DETAIL_CSR_MARKER" not in caplog.text
    finally:
        logger.setLevel(previous_level)


def test_f09d_canonical_csr_der_round_trip_and_original_staged_output():
    original_pem = make_policy_csr().replace("\n", "\r\n")
    csr = checker.validate_csr_pem(
        original_pem, make_config()["switches"][0], make_csr_settings()
    )
    canonical = csr.public_bytes(serialization.Encoding.PEM)
    assert x509.load_pem_x509_csr(canonical).public_bytes(
        serialization.Encoding.DER
    ) == csr.public_bytes(serialization.Encoding.DER)
    assert original_pem != canonical.decode("ascii")
    assert original_pem.endswith("\r\n")


def test_f09d_signing_sends_canonical_csr_only_after_validation(monkeypatch):
    original_pem = make_test_csr().replace("\n", "\r\n")
    signed = []

    class Client:
        def __init__(self, *_):
            pass

        def resolve_ca(self, *_):
            return "0123456789abc"

        def sign_csr(self, pem, **kwargs):
            signed.append(pem)
            return "12345678-1234-4234-9234-123456789abc"

        def get_certificate(self, *_):
            return "CERT"

    monkeypatch.setattr(checker, "retrieve_csr", lambda *a, **k: original_pem)
    monkeypatch.setattr(checker, "OPNsenseClient", Client)
    monkeypatch.setattr(checker, "validate_issued_certificate", lambda *a, **k: None)
    checker.sign_pending_csr(
        make_config()["switches"][0],
        "u",
        "p",
        "newcert",
        make_csr_settings(),
        make_opnsense_settings(),
    )
    assert signed[0] != original_pem
    assert x509.load_pem_x509_csr(signed[0].encode()).public_bytes(
        serialization.Encoding.DER
    ) == x509.load_pem_x509_csr(original_pem.encode()).public_bytes(
        serialization.Encoding.DER
    )

    signed.clear()
    monkeypatch.setattr(
        checker, "retrieve_csr", lambda *a, **k: "A" * (checker.MAX_CSR_PEM_BYTES + 1)
    )
    with pytest.raises(ValueError, match="CSR PEM output exceeds"):
        checker.sign_pending_csr(
            make_config()["switches"][0],
            "u",
            "p",
            "newcert",
            make_csr_settings(),
            make_opnsense_settings(),
        )
    assert not signed


def test_f09d_preflight_summary_oversize_is_read_only_error(monkeypatch):
    connection = FakeCSRConnection(make_test_csr(), summary_output="SECRET" * 12000)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    with pytest.raises(
        checker.RenewalPreflightError, match="certificate summary output exceeds"
    ) as raised:
        checker.renewal_preflight(make_config()["switches"][0], "u", "p")
    assert connection.commands == ["show crypto pki local-certificate summary"]
    assert "SECRET" not in str(raised.value)


def test_f09d_generation_summary_oversize_is_pre_attempt(monkeypatch):
    connection = FakeCSRConnection(make_test_csr(), summary_output="SECRET" * 12000)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    with pytest.raises(
        ValueError, match="certificate summary output exceeds"
    ) as raised:
        checker.generate_csr(
            make_config()["switches"][0], "u", "p", "newcert", make_csr_settings()
        )
    assert not isinstance(raised.value, checker.CSRGenerationError)
    assert not connection.entered_config_mode


def test_f09d_automatic_retrieval_oversize_maps_to_signing_error(monkeypatch):
    switch = make_config()["switches"][0]
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *a, **k: {
            "active_certificate_name": "oldcert",
            "ta_profile": "profile",
            "new_certificate_name": "newcert",
        },
    )
    monkeypatch.setattr(checker, "generate_csr", lambda *a, **k: make_test_csr())
    monkeypatch.setattr(
        checker, "retrieve_csr", lambda *a, **k: "X" * (checker.MAX_CSR_PEM_BYTES + 1)
    )
    with pytest.raises(checker.CSRSigningError, match="pending CSR remains") as raised:
        checker.renew_certificate(
            switch,
            "u",
            "p",
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )
    assert "X" * 100 not in str(raised.value)


def test_f09d_create_response_debug_is_suppressed(monkeypatch, caplog):
    connection = FakeCSRConnection(make_test_csr())
    logger = logging.getLogger("netmiko")
    original = connection.send_command_timing
    previous_level = logger.level
    previous_disable = logging.root.manager.disable
    logger.setLevel(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="netmiko")

    def timing(*args, **kwargs):
        logger.debug("PRIVATE_CREATE_CSR_MARKER")
        return original(*args, **kwargs)

    connection.send_command_timing = timing
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    try:
        checker.generate_csr(
            make_config()["switches"][0], "u", "p", "newcert", make_csr_settings()
        )
        assert logging.root.manager.disable == previous_disable
        logger.debug("ordinary create diagnostics")
        assert "PRIVATE_CREATE_CSR_MARKER" not in caplog.text
        assert "ordinary create diagnostics" in caplog.text
    finally:
        logger.setLevel(previous_level)


def test_f09d_subject_order_and_no_extensions_are_accepted():
    original = x509.load_pem_x509_csr(make_policy_csr().encode("ascii"))
    subject = [
        (attribute.oid, attribute.value)
        for attribute in reversed(list(original.subject))
    ]
    csr = checker.validate_csr_pem(
        make_policy_csr(subject=subject),
        make_config()["switches"][0],
        make_csr_settings(),
    )
    assert len(csr.attributes) == 0
    assert len(csr.extensions) == 0


@pytest.mark.parametrize(
    "subject_change",
    [
        lambda fields: fields[1:],
        lambda fields: [*fields, fields[1]],
        lambda fields: [*fields, (NameOID.SERIAL_NUMBER, "extra")],
        lambda fields: [
            (oid, "x" * 91 if oid == NameOID.COMMON_NAME else value)
            for oid, value in fields
        ],
        lambda fields: [
            (oid, "x" * 101 if oid == NameOID.ORGANIZATION_NAME else value)
            for oid, value in fields
        ],
        lambda fields: [
            (oid, "x" * 101 if oid == NameOID.ORGANIZATIONAL_UNIT_NAME else value)
            for oid, value in fields
        ],
        lambda fields: [
            (oid, "x" * 101 if oid == NameOID.LOCALITY_NAME else value)
            for oid, value in fields
        ],
        lambda fields: [
            (oid, "x" * 101 if oid == NameOID.STATE_OR_PROVINCE_NAME else value)
            for oid, value in fields
        ],
        lambda fields: [
            (oid, "gb" if oid == NameOID.COUNTRY_NAME else value)
            for oid, value in fields
        ],
    ],
)
def test_f09d_subject_rejects_missing_duplicate_extra_and_invalid_lengths(
    subject_change,
):
    fields = [
        (attribute.oid, attribute.value)
        for attribute in x509.load_pem_x509_csr(
            make_policy_csr().encode("ascii")
        ).subject
    ]
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore", message="Attribute's length must be >= 1 and <= 64"
        )
        with pytest.raises(ValueError):
            checker.validate_csr_pem(
                make_policy_csr(subject=subject_change(fields)),
                make_config()["switches"][0],
                make_csr_settings(),
            )


@pytest.mark.parametrize(
    "field", ["organization", "organizational_unit", "locality", "state"]
)
def test_f09d_csr_settings_reject_long_fields(field):
    settings = make_csr_settings()
    settings[field] = "A" * 101
    with pytest.raises(ValueError, match="100 characters"):
        checker.validate_csr_settings(settings)


def test_f09d_create_command_rejects_long_cn_before_mutation():
    switch = make_config()["switches"][0]
    switch["host"] = ".".join(("a" * 63, "b" * 27))
    with pytest.raises(ValueError, match="90-character"):
        checker.build_csr_command(switch, "newcert", "profile", make_csr_settings())


@pytest.mark.parametrize(
    "attribute_oid",
    [x509.ObjectIdentifier("1.2.840.113549.1.9.7"), x509.ObjectIdentifier("1.2.3.4.5")],
)
def test_f09d_csr_rejects_non_extension_attributes(attribute_oid):
    with pytest.raises(ValueError, match="unsupported or duplicate attributes"):
        checker.validate_csr_pem(
            make_policy_csr(attributes=[(attribute_oid, b"marker")]),
            make_config()["switches"][0],
            make_csr_settings(),
        )


def test_f09d_duplicate_extension_request_fails_closed_in_pinned_parser():
    pem = make_policy_csr(
        attributes=[(x509.ObjectIdentifier("1.2.840.113549.1.9.14"), b"invalid")],
        extensions=[
            (x509.SubjectAlternativeName([x509.DNSName("switch.example.com")]), False)
        ],
    )
    with pytest.raises(ValueError, match="malformed attributes"):
        checker.validate_csr_pem(pem, make_config()["switches"][0], make_csr_settings())


def test_f09d_duplicate_extension_parser_exception_maps_to_value_error(monkeypatch):
    pem = make_policy_csr()
    original_loader = checker.x509.load_pem_x509_csr
    parsed = original_loader(pem.encode("ascii"))

    class DuplicateExtensions:
        def __getattr__(self, name):
            return getattr(parsed, name)

        @property
        def extensions(self):
            raise x509.DuplicateExtension(
                "duplicate SAN", ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            )

    monkeypatch.setattr(
        checker.x509, "load_pem_x509_csr", lambda *_: DuplicateExtensions()
    )
    with pytest.raises(ValueError, match="malformed attributes or extensions"):
        checker.validate_csr_pem(pem, make_config()["switches"][0], make_csr_settings())


@pytest.mark.parametrize(
    ("names", "critical", "allowed"),
    [
        ([x509.DNSName("switch.example.com")], False, True),
        ([x509.DNSName("switch.example.com")], True, False),
        ([x509.DNSName("alias.example.com")], False, False),
        (
            [x509.DNSName("switch.example.com"), x509.DNSName("other.example.com")],
            False,
            False,
        ),
        (
            [x509.DNSName("switch.example.com"), x509.DNSName("SWITCH.EXAMPLE.COM")],
            False,
            False,
        ),
        (
            [x509.DNSName("switch.example.com"), x509.RFC822Name("user@example.com")],
            False,
            False,
        ),
        ([x509.DNSName("switch.example.com")] * 102, False, False),
    ],
)
def test_f09d_san_policy(names, critical, allowed):
    pem = make_policy_csr(extensions=[(x509.SubjectAlternativeName(names), critical)])
    if allowed:
        checker.validate_csr_pem(pem, make_config()["switches"][0], make_csr_settings())
    else:
        with pytest.raises(ValueError):
            checker.validate_csr_pem(
                pem, make_config()["switches"][0], make_csr_settings()
            )


def test_f09d_san_accepts_configured_dns_ip_subset_and_101_identities():
    switch = make_config()["switches"][0]
    switch["additional_sans"] = [
        f"alias-{index}.example.com" for index in range(99)
    ] + ["192.0.2.10"]
    names = [x509.DNSName("switch.example.com")]
    names.extend(x509.DNSName(value) for value in switch["additional_sans"][:-1])
    names.append(x509.IPAddress(ipaddress.ip_address("192.0.2.10")))
    assert len(names) == 101
    csr = checker.validate_csr_pem(
        make_policy_csr(extensions=[(x509.SubjectAlternativeName(names), False)]),
        switch,
        make_csr_settings(),
    )
    assert len(csr.extensions[0].value) == 101

    subset = [names[0], names[-1]]
    checker.validate_csr_pem(
        make_policy_csr(extensions=[(x509.SubjectAlternativeName(subset), False)]),
        switch,
        make_csr_settings(),
    )


@pytest.mark.parametrize(
    "extension",
    [
        x509.BasicConstraints(ca=False, path_length=None),
        x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
        x509.KeyUsage(False, False, False, False, False, False, False, False, False),
        x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4.5"), b"x" * 8192),
    ],
)
def test_f09d_rejects_all_other_requested_extensions(extension):
    with pytest.raises(ValueError, match="unsupported requested extensions"):
        checker.validate_csr_pem(
            make_policy_csr(extensions=[(extension, False)]),
            make_config()["switches"][0],
            make_csr_settings(),
        )


def make_opnsense_settings():
    return {
        "base_url": "https://opnsense.example.com:8443",
        "ca": "internal-ca",
        "lifetime_days": 397,
        "digest": "sha256",
    }


def make_test_identity_and_certificate(
    *,
    common_name="switch.example.com",
    certificate_organization="Example Organization",
    dns_names=("switch.example.com",),
    ip_addresses=("192.0.2.10",),
    ca=False,
    eku=(ExtendedKeyUsageOID.SERVER_AUTH, OBSERVED_EKU_OID),
    key_usage=None,
    additional_general_names=(),
    extra_extensions=(),
    certificate_key_matches=True,
    not_before=None,
    not_after=None,
    lifetime_days=397,
    signature_hash=None,
    signature_padding=None,
    authority_cert_serial_number=None,
    issuer_certificate=None,
    issuer_signing_key=None,
):
    if not_before is None:
        not_before = datetime(2026, 1, 1, tzinfo=UTC) - timedelta(minutes=1)
    if not_after is None:
        not_after = not_before + timedelta(days=lifetime_days)
    if signature_hash is None:
        signature_hash = hashes.SHA256()

    csr_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Organization"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Infrastructure"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "Example City"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Example State"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "GB"),
        ]
    )
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(csr_subject)
        .sign(csr_key, hashes.SHA256())
    )
    certificate_subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, certificate_organization),
            *list(csr_subject)[2:],
        ]
    )
    certificate_key = csr_key
    if not certificate_key_matches:
        certificate_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    issuer_subject = certificate_subject
    signing_key = certificate_key
    if issuer_certificate is not None:
        issuer_subject = issuer_certificate.subject
        signing_key = issuer_signing_key
    if authority_cert_serial_number is not None:
        issuer_subject = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Test CA")]
        )
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    builder = (
        x509.CertificateBuilder()
        .subject_name(certificate_subject)
        .issuer_name(issuer_subject)
        .public_key(certificate_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    *[x509.DNSName(name) for name in dns_names],
                    *[
                        x509.IPAddress(ipaddress.ip_address(address))
                        for address in ip_addresses
                    ],
                    *additional_general_names,
                ]
            ),
            critical=False,
        )
    )
    if ca is not None:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)

    if key_usage is not False:
        usage = {
            "digital_signature": True,
            "content_commitment": False,
            "key_encipherment": True,
            "data_encipherment": False,
            "key_agreement": False,
            "key_cert_sign": False,
            "crl_sign": False,
            "encipher_only": False,
            "decipher_only": False,
        }
        if key_usage is not None:
            usage.update(key_usage)
        builder = builder.add_extension(x509.KeyUsage(**usage), critical=False)

    for extension, critical in extra_extensions:
        builder = builder.add_extension(extension, critical=critical)

    if issuer_certificate is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_certificate.public_key()
            ),
            critical=False,
        )

    if authority_cert_serial_number is not None:
        issuer_key_identifier = x509.SubjectKeyIdentifier.from_public_key(
            signing_key.public_key()
        ).digest
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier(
                key_identifier=issuer_key_identifier,
                authority_cert_issuer=[x509.DirectoryName(issuer_subject)],
                authority_cert_serial_number=authority_cert_serial_number,
            ),
            critical=False,
        )

    sign_options = {}
    if signature_padding is not None:
        sign_options["rsa_padding"] = signature_padding
    certificate = builder.sign(signing_key, signature_hash, **sign_options)
    return (
        csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        csr,
        certificate.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )


def make_test_ca(common_name, *, key_type="rsa"):
    if key_type == "ec":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return key, certificate


def write_test_ca_bundle(path, *certificates):
    path.write_bytes(
        b"".join(
            certificate.public_bytes(serialization.Encoding.PEM)
            for certificate in certificates
        )
    )
    path.chmod(0o600)
    return path


def test_verify_issued_certificate_trust_accepts_complete_ca_bundle(tmp_path):
    trusted_key, trusted_ca = make_test_ca("Trusted Test CA")
    _, unrelated_ca = make_test_ca("Unrelated Test CA")
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        issuer_certificate=trusted_ca,
        issuer_signing_key=trusted_key,
    )
    switch = make_config()["switches"][0]
    certificate = checker.validate_issued_certificate(
        certificate_pem,
        csr,
        switch,
        397,
        digest="sha256",
    )
    ca_file = write_test_ca_bundle(
        tmp_path / "ca-bundle.pem",
        unrelated_ca,
        trusted_ca,
    )

    checker.verify_issued_certificate_trust(
        certificate, switch, checker.capture_verification_ca(ca_file)
    )


def test_verify_issued_certificate_trust_accepts_ip_host_identity(tmp_path):
    trusted_key, trusted_ca = make_test_ca("Trusted Test CA")
    _, csr, certificate_pem = make_test_identity_and_certificate(
        common_name="192.0.2.10",
        dns_names=(),
        ip_addresses=("192.0.2.10",),
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        issuer_certificate=trusted_ca,
        issuer_signing_key=trusted_key,
    )
    switch = {"host": "192.0.2.10"}
    certificate = checker.validate_issued_certificate(
        certificate_pem,
        csr,
        switch,
        397,
        digest="sha256",
    )
    ca_file = write_test_ca_bundle(tmp_path / "ca.pem", trusted_ca)

    checker.verify_issued_certificate_trust(
        certificate, switch, checker.capture_verification_ca(ca_file)
    )


@pytest.mark.parametrize(
    ("contents", "message"),
    [
        (b"", "does not contain any trusted certificates"),
        (b"not a certificate", "does not contain valid PEM certificates"),
    ],
)
def test_verify_issued_certificate_trust_rejects_empty_or_malformed_bundle(
    tmp_path, contents, message
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(contents)
    ca_file.chmod(0o600)

    with pytest.raises(ValueError, match=message):
        checker.verify_issued_certificate_trust(
            certificate,
            make_config()["switches"][0],
            checker.capture_verification_ca(ca_file),
        )


def test_capture_verification_ca_rechecks_secure_file_metadata(tmp_path):
    _, trusted_ca = make_test_ca("Trusted Test CA")
    ca_file = write_test_ca_bundle(tmp_path / "ca.pem", trusted_ca)
    ca_file.chmod(0o620)

    with pytest.raises(SecureFileError, match="group-writable"):
        checker.capture_verification_ca(ca_file)


def test_verification_ca_snapshot_accepts_exact_mib_and_rejects_one_more(tmp_path):
    _, trusted_ca = make_test_ca("Boundary Test CA")
    pem = trusted_ca.public_bytes(serialization.Encoding.PEM)
    ca_file = tmp_path / "ca.pem"
    ca_file.write_bytes(
        pem + b" " * (checker.MAX_VERIFICATION_CA_FILE_BYTES - len(pem))
    )

    snapshot = checker.get_verification_ca_file(
        {"verification": {"ca_file": str(ca_file)}}, tmp_path / "config.toml"
    )
    assert len(snapshot.pem) == checker.MAX_VERIFICATION_CA_FILE_BYTES

    ca_file.write_bytes(snapshot.pem + b" ")
    with pytest.raises(ValueError, match="exceeds 1048576 bytes"):
        checker.get_verification_ca_file(
            {"verification": {"ca_file": str(ca_file)}}, tmp_path / "config.toml"
        )


def test_verification_ca_snapshot_survives_path_replacement_for_both_trust_paths(
    monkeypatch, tmp_path
):
    trusted_key, trusted_ca = make_test_ca("Snapshot CA A")
    _, other_ca = make_test_ca("Replacement CA B")
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        issuer_certificate=trusted_ca,
        issuer_signing_key=trusted_key,
    )
    switch = make_config()["switches"][0]
    certificate = checker.validate_issued_certificate(
        certificate_pem, csr, switch, 397, digest="sha256"
    )
    ca_file = write_test_ca_bundle(tmp_path / "ca.pem", trusted_ca)
    snapshot = checker.get_verification_ca_file(
        {"verification": {"ca_file": str(ca_file)}}, tmp_path / "config.toml"
    )
    assert "BEGIN CERTIFICATE" not in repr(snapshot)
    replacement = write_test_ca_bundle(tmp_path / "replacement.pem", other_ca)
    replacement.replace(ca_file)

    checker.verify_issued_certificate_trust(certificate, switch, snapshot)
    with pytest.raises(ValueError, match="failed pre-install trust verification"):
        checker.verify_issued_certificate_trust(
            certificate, switch, checker.capture_verification_ca(ca_file)
        )

    expected_ca_der = trusted_ca.public_bytes(serialization.Encoding.DER)
    unexpected_ca_der = other_ca.public_bytes(serialization.Encoding.DER)
    checked_contexts = []

    def inspect_tls_trust(addresses, host, context, deadline, socket_timeout):
        trusted = context.get_ca_certs(binary_form=True)
        assert expected_ca_der in trusted
        assert unexpected_ca_der not in trusted
        assert context.check_hostname
        assert context.verify_mode == checker.ssl.CERT_REQUIRED
        checked_contexts.append(context)
        return certificate.public_bytes(serialization.Encoding.DER)

    monkeypatch.setattr(checker, "_read_live_https_leaf", inspect_tls_trust)
    monkeypatch.setattr(
        checker,
        "_resolve_live_https_addresses",
        lambda host, deadline: [(checker.socket.AF_INET, ("192.0.2.10", 443))],
    )
    checker.verify_live_https_certificate(switch, snapshot, certificate)
    assert len(checked_contexts) == 1


@pytest.mark.parametrize(
    "stage",
    [
        "preinstall",
        "live",
        "install",
        "renew",
        "renew_due",
        "explicit_install",
        "explicit_renew",
    ],
)
def test_certificate_orchestration_rejects_ca_path_before_work(monkeypatch, stage):
    ca_path = Path("public-ca.pem")
    switch = make_config()["switches"][0]
    monkeypatch.setattr(
        checker,
        "open_secure_file",
        lambda *args, **kwargs: pytest.fail("Orchestration must not reopen CA path"),
    )
    monkeypatch.setattr(
        checker,
        "get_device_parameters",
        lambda *args: pytest.fail("Invalid CA must fail before SSH setup"),
    )
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: pytest.fail("Invalid CA must fail before renewal"),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Invalid CA must fail before credentials"),
    )

    def call_stage():
        if stage == "preinstall":
            checker.verify_issued_certificate_trust(object(), switch, ca_path)
        elif stage == "live":
            checker.verify_live_https_certificate(switch, ca_path, object())
        elif stage == "install":
            checker.install_pending_certificate(
                switch,
                "user",
                "password",
                "webcert2027",
                "certificate",
                make_csr_settings(),
                397,
                ca_path,
                digest="sha256",
            )
        elif stage == "renew":
            checker.renew_certificate(
                switch,
                "user",
                "password",
                make_csr_settings(),
                make_opnsense_settings(),
                ca_path,
            )
        elif stage == "renew_due":
            checker.renew_due_certificates(
                [switch],
                Path("config.toml"),
                30,
                make_csr_settings(),
                make_opnsense_settings(),
                ca_path,
            )
        else:
            args = SimpleNamespace(
                renew=stage == "explicit_renew",
                install_certificate=stage == "explicit_install",
            )
            checker.run_explicit_operation(
                args,
                [switch],
                make_csr_settings(),
                make_opnsense_settings(),
                ca_path,
                "certificate",
            )

    with pytest.raises(ValueError, match="captured verification CA snapshot"):
        call_stage()


def test_get_opnsense_settings_validates_configuration():
    config = make_config()
    config["opnsense"] = make_opnsense_settings()

    assert checker.get_opnsense_settings(config) == make_opnsense_settings()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("base_url", "http://opnsense.example.com"),
        ("ca", ""),
        ("ca", "internal-ca\nother"),
        ("lifetime_days", True),
        ("lifetime_days", 0),
        ("lifetime_days", 3651),
        ("digest", "sha1"),
        ("digest", "SHA256"),
    ],
)
def test_get_opnsense_settings_rejects_invalid_values(field, value):
    config = make_config()
    config["opnsense"] = make_opnsense_settings()
    config["opnsense"][field] = value

    with pytest.raises(ValueError, match=f"opnsense.{field}"):
        checker.get_opnsense_settings(config)


@pytest.mark.parametrize("field", ["api_key", "api_secret"])
def test_get_opnsense_settings_rejects_credentials(field):
    config = make_config()
    config["opnsense"] = make_opnsense_settings()
    config["opnsense"][field] = "must-not-be-accepted"

    with pytest.raises(
        ValueError, match="only through environment variables"
    ) as raised:
        checker.get_opnsense_settings(config)

    assert "must-not-be-accepted" not in str(raised.value)


def test_validate_switch_signing_identity_accepts_dns_host():
    switch = make_config()["switches"][0]
    switch["host"] = "switch-management.example.com"

    identities = checker.validate_switch_signing_identity(switch)

    assert identities["common_name"] == "switch-management.example.com"


def test_validate_issued_certificate():
    _, csr, certificate_pem = make_test_identity_and_certificate()

    certificate = checker.validate_issued_certificate(
        certificate_pem,
        csr,
        make_config()["switches"][0],
        397,
        now=datetime(2026, 1, 1, tzinfo=UTC),
        digest="sha256",
    )

    assert certificate.public_key().key_size == 2048


@pytest.mark.parametrize(
    ("switch", "common_name", "dns_names", "ip_addresses"),
    [
        (
            {"host": "switch.example.com"},
            "switch.example.com",
            ("SWITCH.EXAMPLE.COM",),
            (),
        ),
        ({"host": "192.0.2.10"}, "192.0.2.10", (), ("192.0.2.10",)),
        ({"host": "2001:db8::10"}, "2001:db8::10", (), ("2001:0db8::10",)),
        (
            {
                "host": "switch.example.com",
                "additional_sans": ["alias.example.com", "192.0.2.10", "2001:db8::10"],
            },
            "switch.example.com",
            ("switch.example.com", "alias.example.com"),
            ("192.0.2.10", "2001:0db8::10"),
        ),
    ],
)
def test_validate_issued_certificate_accepts_exact_configured_identity_sets(
    switch, common_name, dns_names, ip_addresses
):
    _, csr, certificate_pem = make_test_identity_and_certificate(
        common_name=common_name,
        dns_names=dns_names,
        ip_addresses=ip_addresses,
    )

    checker.validate_issued_certificate(
        certificate_pem,
        csr,
        switch,
        397,
        now=datetime(2026, 1, 1, tzinfo=UTC),
        digest="sha256",
    )


@pytest.mark.parametrize(
    ("dns_names", "ip_addresses", "message"),
    [
        (("switch.example.com", "extra.example.com"), ("192.0.2.10",), "DNS SAN"),
        (("switch.example.com",), ("192.0.2.10", "192.0.2.11"), "IP SAN"),
    ],
)
def test_validate_issued_certificate_rejects_unexpected_sans(
    dns_names, ip_addresses, message
):
    _, csr, certificate_pem = make_test_identity_and_certificate(
        dns_names=dns_names,
        ip_addresses=ip_addresses,
    )

    with pytest.raises(ValueError, match=message):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            now=datetime(2026, 1, 1, tzinfo=UTC),
            digest="sha256",
        )


def test_validate_issued_certificate_contains_zero_aki_serial_warning():
    _, csr, certificate_pem = make_test_identity_and_certificate(
        authority_cert_serial_number=0
    )
    parsed_certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))

    assert parsed_certificate.serial_number > 0
    with warnings.catch_warnings():
        warnings.simplefilter("error", CryptographyDeprecationWarning)
        with pytest.raises(
            CryptographyDeprecationWarning,
            match="Parsed a serial number which wasn't positive",
        ):
            _ = parsed_certificate.extensions

    with warnings.catch_warnings():
        warnings.simplefilter("error", CryptographyDeprecationWarning)
        certificate = checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            now=datetime(2026, 1, 1, tzinfo=UTC),
            digest="sha256",
        )
        authority_key_identifier = checker._require_extension(
            certificate,
            ExtensionOID.AUTHORITY_KEY_IDENTIFIER,
            "Authority Key Identifier",
        )

    assert authority_key_identifier.authority_cert_serial_number == 0


def test_validate_issued_certificate_rejects_public_key_mismatch():
    _, csr, certificate_pem = make_test_identity_and_certificate(
        certificate_key_matches=False
    )

    with pytest.raises(ValueError, match="public key does not match"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            now=datetime(2026, 1, 1, tzinfo=UTC),
            digest="sha256",
        )


def test_validate_issued_certificate_rejects_incorrect_cn():
    _, csr, certificate_pem = make_test_identity_and_certificate(
        common_name="wrong.example.com"
    )

    with pytest.raises(ValueError, match="CN must equal"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            now=datetime(2026, 1, 1, tzinfo=UTC),
            digest="sha256",
        )


def test_validate_issued_certificate_rejects_incorrect_subject():
    _, csr, certificate_pem = make_test_identity_and_certificate(
        certificate_organization="Wrong Organization"
    )
    with pytest.raises(ValueError, match="subject does not match the CSR"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"dns_names": ()}, "DNS SAN"),
        ({"ip_addresses": ()}, "IP SAN"),
        ({"ca": None}, "missing Basic Constraints"),
        ({"ca": True}, "CA to FALSE"),
        ({"eku": None}, "missing Extended Key Usage"),
        ({"eku": (ExtendedKeyUsageOID.CLIENT_AUTH,)}, "serverAuth"),
    ],
)
def test_validate_issued_certificate_rejects_required_extension_errors(kwargs, message):
    _, csr, certificate_pem = make_test_identity_and_certificate(**kwargs)

    with pytest.raises(ValueError, match=message):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            now=datetime(2026, 1, 1, tzinfo=UTC),
            digest="sha256",
        )


@pytest.mark.parametrize(
    ("not_before", "not_after", "message"),
    [
        (
            datetime(2026, 1, 1, 0, 10, tzinfo=UTC),
            datetime(2027, 2, 2, 0, 10, tzinfo=UTC),
            "not yet valid",
        ),
        (
            datetime(2024, 1, 1, tzinfo=UTC),
            datetime(2025, 2, 1, tzinfo=UTC),
            "expired",
        ),
        (
            datetime(2026, 1, 1, tzinfo=UTC),
            datetime(2026, 2, 1, tzinfo=UTC),
            "inconsistent",
        ),
    ],
)
def test_validate_issued_certificate_rejects_invalid_validity(
    not_before, not_after, message
):
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=not_before,
        not_after=not_after,
    )

    with pytest.raises(ValueError, match=message):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            now=datetime(2026, 1, 1, tzinfo=UTC),
            digest="sha256",
        )


def test_validate_issued_certificate_rejects_malformed_pem():
    _, csr, _ = make_test_identity_and_certificate()

    with pytest.raises(ValueError, match="not valid PEM"):
        checker.validate_issued_certificate(
            "not a certificate",
            csr,
            make_config()["switches"][0],
            397,
            now=datetime(2026, 1, 1, tzinfo=UTC),
            digest="sha256",
        )


def test_validate_issued_certificate_rejects_sha1_signature():
    certificate_pem = (FIXTURES_DIR / "rsa_sha1_certificate.pem").read_text(
        encoding="ascii"
    )
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))

    assert certificate.signature_hash_algorithm.name == "sha1"
    with pytest.raises(ValueError, match="signature does not match opnsense.digest"):
        checker._validate_issued_signature(certificate, "sha256")


@pytest.mark.parametrize(
    ("dns_names", "ip_addresses", "additional_general_names", "message"),
    [
        (("switch.example.com", "SWITCH.EXAMPLE.COM"), ("192.0.2.10",), (), "DNS SAN"),
        (("switch.example.com",), ("192.0.2.10", "192.0.2.10"), (), "IP SAN"),
        (
            ("switch.example.com",),
            ("192.0.2.10",),
            (x509.RFC822Name("user@example.com"),),
            "unsupported identity type",
        ),
    ],
)
def test_issued_certificate_rejects_duplicate_or_unsupported_san(
    dns_names, ip_addresses, additional_general_names, message
):
    _, csr, certificate_pem = make_test_identity_and_certificate(
        dns_names=dns_names,
        ip_addresses=ip_addresses,
        additional_general_names=additional_general_names,
    )
    with pytest.raises(ValueError, match=message):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )


@pytest.mark.parametrize(
    "eku",
    [
        (ExtendedKeyUsageOID.SERVER_AUTH,),
        (x509.ObjectIdentifier("1.3.6.1.5.5.8.2.2"),),
        (
            ExtendedKeyUsageOID.SERVER_AUTH,
            x509.ObjectIdentifier("1.3.6.1.5.5.8.2.2"),
            ExtendedKeyUsageOID.CLIENT_AUTH,
        ),
        (ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE),
        (
            ExtendedKeyUsageOID.SERVER_AUTH,
            ExtendedKeyUsageOID.SERVER_AUTH,
            x509.ObjectIdentifier("1.3.6.1.5.5.8.2.2"),
        ),
    ],
)
def test_issued_certificate_rejects_nonexact_eku(eku):
    _, csr, certificate_pem = make_test_identity_and_certificate(eku=eku)
    with pytest.raises(ValueError, match="Extended Key Usage must contain exactly"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )


@pytest.mark.parametrize(
    "key_usage",
    [
        False,
        {"digital_signature": False},
        {"key_encipherment": False},
        {"content_commitment": True},
        {"data_encipherment": True},
        {"key_agreement": True},
        {"key_cert_sign": True},
        {"crl_sign": True},
    ],
)
def test_issued_certificate_rejects_nonexact_key_usage(key_usage):
    _, csr, certificate_pem = make_test_identity_and_certificate(key_usage=key_usage)
    with pytest.raises(ValueError, match="Key Usage"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )


@pytest.mark.parametrize(
    ("digest", "hash_algorithm", "issuer_key_type"),
    [
        ("sha256", hashes.SHA256(), "rsa"),
        ("sha256", hashes.SHA256(), "ec"),
        ("sha384", hashes.SHA384(), "rsa"),
        ("sha384", hashes.SHA384(), "ec"),
        ("sha512", hashes.SHA512(), "rsa"),
        ("sha512", hashes.SHA512(), "ec"),
    ],
)
def test_issued_signature_accepts_configured_digest_and_issuer_family(
    tmp_path, digest, hash_algorithm, issuer_key_type
):
    issuer_key, issuer_certificate = make_test_ca(
        "Synthetic Issuer", key_type=issuer_key_type
    )
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        issuer_certificate=issuer_certificate,
        issuer_signing_key=issuer_key,
        signature_hash=hash_algorithm,
    )
    certificate = checker.validate_issued_certificate(
        certificate_pem,
        csr,
        make_config()["switches"][0],
        397,
        digest=digest,
        require_fresh_issuance=True,
    )
    ca_file = write_test_ca_bundle(tmp_path / "issuer.pem", issuer_certificate)
    checker.verify_issued_certificate_trust(
        certificate,
        make_config()["switches"][0],
        checker.capture_verification_ca(ca_file),
    )


@pytest.mark.parametrize(
    ("configured_digest", "signature_hash"),
    [
        ("sha256", hashes.SHA384()),
        ("sha256", hashes.SHA3_256()),
        ("sha384", hashes.SHA512()),
    ],
)
def test_issued_signature_rejects_unrequested_hash(configured_digest, signature_hash):
    _, csr, certificate_pem = make_test_identity_and_certificate(
        signature_hash=signature_hash
    )
    with pytest.raises(ValueError, match="signature does not match opnsense.digest"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest=configured_digest,
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )


def test_issued_signature_rejects_rsa_pss():
    _, csr, certificate_pem = make_test_identity_and_certificate(
        signature_padding=padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    )
    with pytest.raises(ValueError, match="signature does not match opnsense.digest"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=datetime(2026, 1, 1, tzinfo=UTC),
        )


@pytest.mark.parametrize(
    "signature_oid",
    [x509.ObjectIdentifier("1.2.3.4"), checker.SignatureAlgorithmOID.RSA_WITH_SHA384],
)
def test_issued_signature_rejects_unknown_or_mismatched_oid(signature_oid):
    certificate = SimpleNamespace(
        signature_hash_algorithm=hashes.SHA256(),
        signature_algorithm_oid=signature_oid,
    )
    with pytest.raises(ValueError, match="signature does not match opnsense.digest"):
        checker._validate_issued_signature(certificate, "sha256")


@pytest.mark.parametrize(
    ("lifetime_adjustment", "accepted"),
    [(0, True), (-1, False), (1, False)],
)
def test_issued_certificate_requires_exact_lifetime_seconds(
    lifetime_adjustment, accepted
):
    not_before = datetime(2026, 1, 1, tzinfo=UTC)
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=not_before,
        not_after=not_before + timedelta(days=397, seconds=lifetime_adjustment),
    )
    if accepted:
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=not_before,
        )
    else:
        with pytest.raises(ValueError, match="opnsense.lifetime_days"):
            checker.validate_issued_certificate(
                certificate_pem,
                csr,
                make_config()["switches"][0],
                397,
                digest="sha256",
                now=not_before,
            )


@pytest.mark.parametrize(
    ("offset_seconds", "accepted"),
    [(-301, False), (-300, True), (0, True), (1, False)],
)
def test_issued_certificate_freshness_boundary(offset_seconds, accepted):
    reference = datetime(2026, 1, 1, tzinfo=UTC)
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=reference + timedelta(seconds=offset_seconds)
    )
    if accepted:
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=reference,
            require_fresh_issuance=True,
        )
    else:
        with pytest.raises(ValueError, match="freshness window|not yet valid"):
            checker.validate_issued_certificate(
                certificate_pem,
                csr,
                make_config()["switches"][0],
                397,
                digest="sha256",
                now=reference,
                require_fresh_issuance=True,
            )


def test_issued_certificate_uses_one_freshness_reference(monkeypatch):
    reference = datetime(2026, 1, 1, tzinfo=UTC)
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=reference - timedelta(minutes=5)
    )

    class CountingClock(datetime):
        calls = 0

        @classmethod
        def now(cls, tz=None):
            assert tz is UTC
            cls.calls += 1
            return reference

    monkeypatch.setattr(checker, "datetime", CountingClock)
    checker.validate_issued_certificate(
        certificate_pem,
        csr,
        make_config()["switches"][0],
        397,
        digest="sha256",
        require_fresh_issuance=True,
    )
    assert CountingClock.calls == 1


def test_issued_certificate_rejects_expiry_at_current_time():
    reference = datetime(2026, 1, 1, tzinfo=UTC)
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=reference - timedelta(days=397), not_after=reference
    )
    with pytest.raises(ValueError, match="expired"):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            make_config()["switches"][0],
            397,
            digest="sha256",
            now=reference,
        )


def test_issued_certificate_allows_noncritical_opnsense_extensions():
    extras = (
        (x509.SubjectKeyIdentifier(b"synthetic-key-id"), False),
        (
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("2.16.840.1.113730.1.1"), b"\x03\x02\x00\x40"
            ),
            False,
        ),
        (
            x509.UnrecognizedExtension(
                x509.ObjectIdentifier("2.16.840.1.113730.1.13"), b"\x16\x04test"
            ),
            False,
        ),
    )
    _, csr, certificate_pem = make_test_identity_and_certificate(
        extra_extensions=extras
    )
    checker.validate_issued_certificate(
        certificate_pem,
        csr,
        make_config()["switches"][0],
        397,
        digest="sha256",
        now=datetime(2026, 1, 1, tzinfo=UTC),
    )


@pytest.mark.parametrize(
    "argv",
    [
        ["aruba_cert_renewer.py", "--sign-csr", "--certificate-name", "newcert"],
        ["aruba_cert_renewer.py", "--sign-csr", "--switch", "EXAMPLE-SWITCH"],
        [
            "aruba_cert_renewer.py",
            "--sign-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "newcert",
        ],
    ],
)
def test_sign_csr_requires_arguments_before_credentials(monkeypatch, argv):
    monkeypatch.setattr(checker.sys, "argv", argv)
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )

    assert checker.main() == checker.EXIT_ERROR


def test_sign_pending_csr_retrieves_existing_csr_and_never_generates(monkeypatch):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    calls = []

    def fake_retrieve(*args, **kwargs):
        calls.append("retrieve")
        return csr_pem

    class FakeOPNsenseClient:
        def __init__(self, base_url):
            calls.append(("client", base_url))

        def resolve_ca(self, description):
            calls.append(("resolve", description))
            return "0123456789abc"

        def sign_csr(self, supplied_csr, **kwargs):
            calls.append(("sign", supplied_csr, kwargs))
            return "12345678-1234-4234-9234-123456789abc"

        def get_certificate(self, certificate_uuid):
            calls.append(("get", certificate_uuid))
            return certificate_pem

    monkeypatch.setattr(checker, "retrieve_csr", fake_retrieve)
    monkeypatch.setattr(
        checker,
        "generate_csr",
        lambda *args, **kwargs: pytest.fail("CSR generation must not be invoked"),
    )
    monkeypatch.setattr(checker, "OPNsenseClient", FakeOPNsenseClient)

    result = checker.sign_pending_csr(
        make_config()["switches"][0],
        "username",
        "password",
        "webcert2027",
        make_csr_settings(),
        make_opnsense_settings(),
    )

    assert result == certificate_pem
    assert calls[0] == "retrieve"
    sign_call = next(
        call for call in calls if isinstance(call, tuple) and call[0] == "sign"
    )
    assert sign_call[2]["dns_names"] == ["switch.example.com"]
    assert sign_call[2]["ip_addresses"] == ["192.0.2.10"]


def test_opnsense_description_preserves_normal_and_boundary_values():
    certificate_name = "webcert-20260829-01"
    normal_host = "switch.example.com"
    normal = checker.build_opnsense_certificate_description(
        certificate_name, normal_host
    )
    assert normal == f"Aruba Web certificate {certificate_name} for {normal_host}"
    assert len(normal) < opnsense_client.MAX_DESCRIPTION_CHARS

    boundary_host = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 17))
    assert checker.parse_identity(boundary_host)["kind"] == "dns"
    boundary = checker.build_opnsense_certificate_description(
        certificate_name, boundary_host
    )
    assert len(boundary) == opnsense_client.MAX_DESCRIPTION_CHARS
    assert boundary.endswith(boundary_host)


def test_opnsense_description_bounds_long_certificate_name_and_host():
    long_name = "webcert-" + "x" * 300
    long_host = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
    assert checker.validate_cli_identifier(long_name, "certificate name") == long_name
    assert checker.parse_identity(long_host)["value"] == long_host

    description = checker.build_opnsense_certificate_description(long_name, long_host)
    assert len(description) == opnsense_client.MAX_DESCRIPTION_CHARS
    assert description == f"Aruba Web certificate {long_name} for {long_host}"[:255]


def setup_long_host_opnsense_signing(monkeypatch):
    host = ".".join(("a" * 50, "b" * 13))
    config = make_config()
    switch = config["switches"][0]
    switch["host"] = host
    switch["additional_sans"] = []
    _, switches = checker.validate_config(config)
    assert switches[0]["host"] == host

    monkeypatch.setenv("OPNSENSE_API_KEY", "synthetic-key")
    monkeypatch.setenv("OPNSENSE_API_SECRET", "synthetic-secret")
    monkeypatch.delenv("OPNSENSE_API_KEY_FILE", raising=False)
    monkeypatch.delenv("OPNSENSE_API_SECRET_FILE", raising=False)
    client = checker.OPNsenseClient(make_opnsense_settings()["base_url"])
    calls = []

    def fake_request(method, path, payload=None):
        calls.append((method, path, payload))
        if path == opnsense_client.CA_LIST_PATH:
            return {
                "rows": [{"descr": "internal-ca", "caref": "0123456789abc"}],
                "count": 1,
            }
        if path == opnsense_client.CERT_ADD_PATH:
            return {"result": "saved", "uuid": "12345678-1234-4234-9234-123456789abc"}
        return {"status": "ok", "payload": "CERTIFICATE"}

    monkeypatch.setattr(client, "_request_json", fake_request)
    monkeypatch.setattr(checker, "OPNsenseClient", lambda base_url: client)
    monkeypatch.setattr(
        checker, "retrieve_csr", lambda *args, **kwargs: make_test_csr(common_name=host)
    )
    monkeypatch.setattr(
        checker, "validate_issued_certificate", lambda *args, **kwargs: None
    )
    return switch, host, calls


def test_staged_signing_bounds_description_without_changing_dns_san(monkeypatch):
    switch, host, calls = setup_long_host_opnsense_signing(monkeypatch)
    certificate_name = "webcert-" + "x" * 200
    monkeypatch.setattr(
        checker,
        "generate_csr",
        lambda *args: pytest.fail("Staged signing must not generate a CSR"),
    )

    result = checker.sign_pending_csr(
        switch,
        "username",
        "password",
        certificate_name,
        make_csr_settings(),
        make_opnsense_settings(),
    )

    assert result == "CERTIFICATE\n"
    cert = next(
        payload["cert"]
        for _, path, payload in calls
        if path == opnsense_client.CERT_ADD_PATH
    )
    assert len(cert["descr"]) == opnsense_client.MAX_DESCRIPTION_CHARS
    assert cert["altnames_dns"] == host
    assert cert["altnames_ip"] == ""


def test_automatic_renewal_bounds_description_after_csr_creation(monkeypatch):
    switch, host, calls = setup_long_host_opnsense_signing(monkeypatch)
    certificate_name = "webcert-" + "x" * 200
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "webcert2026",
            "ta_profile": "webprofile2026",
            "new_certificate_name": certificate_name,
        },
    )
    generated = []
    monkeypatch.setattr(
        checker,
        "generate_csr",
        lambda *args: generated.append(args) or "generated CSR",
    )
    monkeypatch.setattr(
        checker, "install_pending_certificate", lambda *args, **kwargs: object()
    )
    monkeypatch.setattr(checker, "verify_live_https_certificate", lambda *args: None)

    result = checker.renew_certificate(
        switch,
        "username",
        "password",
        make_csr_settings(),
        make_opnsense_settings(),
        synthetic_ca_snapshot(),
    )

    assert result == certificate_name
    assert generated[0][0] is switch
    assert generated[0][3] == certificate_name
    cert = next(
        payload["cert"]
        for _, path, payload in calls
        if path == opnsense_client.CERT_ADD_PATH
    )
    assert len(cert["descr"]) == opnsense_client.MAX_DESCRIPTION_CHARS
    assert cert["altnames_dns"] == host


def signing_config_text():
    return f"""
[ssh]
known_hosts_file = "{KNOWN_HOSTS_FILE.resolve()}"

[csr]
organization = "Example Organization"
organizational_unit = "Infrastructure"
locality = "Example City"
state = "Example State"
country = "GB"
key_type = "rsa"
key_size = 2048

[opnsense]
base_url = "https://opnsense.example.com:8443"
ca = "internal-ca"
lifetime_days = 397
digest = "sha256"

[[switches]]
name = "EXAMPLE-SWITCH"
host = "switch.example.com"
additional_sans = ["192.0.2.10"]
""".strip()


def test_sign_csr_main_writes_validated_certificate(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    output_file = tmp_path / "certificate.pem"
    config_file.write_text(signing_config_text(), encoding="utf-8")
    certificate_pem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--sign-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-output",
            str(output_file),
        ],
    )
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    monkeypatch.setattr(
        checker, "sign_pending_csr", lambda *args, **kwargs: certificate_pem
    )

    assert checker.main() == checker.EXIT_OK
    assert output_file.read_text(encoding="ascii") == certificate_pem


def test_sign_csr_does_not_write_output_when_validation_fails(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    output_file = tmp_path / "certificate.pem"
    config_file.write_text(signing_config_text(), encoding="utf-8")
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--sign-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-output",
            str(output_file),
        ],
    )
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    monkeypatch.setattr(
        checker,
        "sign_pending_csr",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            ValueError("issued certificate validation failed")
        ),
    )

    assert checker.main() == checker.EXIT_ERROR
    assert not output_file.exists()


@pytest.mark.parametrize("failure", ["eku", "freshness"])
def test_sign_csr_nonconforming_leaf_is_rejected_before_output(
    monkeypatch, tmp_path, failure
):
    config_file = tmp_path / "config.toml"
    output_file = tmp_path / "certificate.pem"
    config_file.write_text(signing_config_text(), encoding="utf-8")
    certificate_kwargs = {"not_before": datetime.now(UTC) - timedelta(minutes=1)}
    if failure == "eku":
        certificate_kwargs["eku"] = (ExtendedKeyUsageOID.SERVER_AUTH,)
    else:
        certificate_kwargs["not_before"] = datetime.now(UTC) - timedelta(minutes=6)
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        **certificate_kwargs
    )

    class FakeOPNsenseClient:
        def __init__(self, base_url):
            pass

        def resolve_ca(self, description):
            return "synthetic-ca-ref"

        def sign_csr(self, supplied_csr, **kwargs):
            assert supplied_csr == csr_pem
            return "12345678-1234-4234-9234-123456789abc"

        def get_certificate(self, certificate_uuid):
            return certificate_pem

    monkeypatch.setattr(checker, "OPNsenseClient", FakeOPNsenseClient)
    monkeypatch.setattr(checker, "retrieve_csr", lambda *args: csr_pem)
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--sign-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-output",
            str(output_file),
        ],
    )

    assert checker.main() == checker.EXIT_ERROR
    assert not output_file.exists()


def test_existing_certificate_output_is_not_overwritten(monkeypatch, tmp_path):
    output_file = tmp_path / "certificate.pem"
    output_file.write_text("existing certificate", encoding="ascii")
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--sign-csr",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-output",
            str(output_file),
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )

    assert checker.main() == checker.EXIT_ERROR
    assert output_file.read_text(encoding="ascii") == "existing certificate"


def make_install_args(**overrides):
    values = {
        "generate_csr": False,
        "retrieve_csr": False,
        "sign_csr": False,
        "install_certificate": True,
        "switch_name": "EXAMPLE-SWITCH",
        "certificate_name": "webcert2027",
        "csr_output": None,
        "certificate_output": None,
        "certificate_input": Path("certificate.pem"),
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"switch_name": None}, "requires --switch"),
        ({"certificate_name": None}, "requires --certificate-name"),
        ({"certificate_input": None}, "requires --certificate-input"),
    ],
)
def test_install_certificate_requires_explicit_arguments(overrides, message):
    with pytest.raises(ValueError, match=message):
        checker.validate_cli_args(make_install_args(**overrides))


@pytest.mark.parametrize(
    "other_operation", ["generate_csr", "retrieve_csr", "sign_csr"]
)
def test_install_certificate_is_mutually_exclusive(other_operation):
    args = make_install_args()
    setattr(args, other_operation, True)

    with pytest.raises(ValueError, match="mutually exclusive"):
        checker.validate_cli_args(args)


def test_certificate_input_is_install_only():
    args = make_install_args(
        install_certificate=False,
        switch_name=None,
        certificate_name=None,
    )

    with pytest.raises(ValueError, match="requires --install-certificate"):
        checker.validate_cli_args(args)


def test_read_certificate_input_preserves_complete_pem(tmp_path):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate_file = tmp_path / "certificate.pem"
    certificate_file.write_text(certificate_pem, encoding="ascii")

    assert checker.read_certificate_input(certificate_file) == certificate_pem


@pytest.mark.parametrize(
    "contents",
    [
        b"not a certificate",
        b"\xff-----BEGIN CERTIFICATE-----\n",
        (b"-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n"),
    ],
)
def test_read_certificate_input_rejects_malformed_or_non_certificate_input(
    tmp_path, contents
):
    certificate_file = tmp_path / "certificate.pem"
    certificate_file.write_bytes(contents)

    with pytest.raises(ValueError):
        checker.read_certificate_input(certificate_file)


def test_read_certificate_input_rejects_a_certificate_bundle(tmp_path):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate_file = tmp_path / "certificate.pem"
    certificate_file.write_text(certificate_pem + certificate_pem, encoding="ascii")

    with pytest.raises(ValueError, match="exactly one"):
        checker.read_certificate_input(certificate_file)


def test_read_certificate_input_is_bounded(tmp_path):
    certificate_file = tmp_path / "certificate.pem"
    certificate_file.write_bytes(b"A" * (checker.MAX_CERTIFICATE_INPUT_BYTES + 1))

    with pytest.raises(ValueError, match="exceeds"):
        checker.read_certificate_input(certificate_file)


def test_read_certificate_input_accepts_symlink_to_regular_file(tmp_path):
    _, _, certificate_pem = make_test_identity_and_certificate()
    target = tmp_path / "target.pem"
    target.write_text(certificate_pem, encoding="ascii")
    link = tmp_path / "link.pem"
    link.symlink_to(target)

    assert checker.read_certificate_input(link) == certificate_pem


def test_read_certificate_input_rejects_directory(tmp_path):
    with pytest.raises(ValueError, match="not a regular file"):
        checker.read_certificate_input(tmp_path)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO required")
def test_read_certificate_input_rejects_fifo_without_blocking(tmp_path):
    fifo = tmp_path / "certificate.fifo"
    os.mkfifo(fifo)
    result = multiprocessing.get_context("fork").Queue()

    def read_fifo():
        try:
            checker.read_certificate_input(fifo)
        except ValueError as error:
            result.put(str(error))

    process = multiprocessing.get_context("fork").Process(target=read_fifo)
    process.start()
    process.join(2)
    if process.is_alive():
        process.terminate()
        process.join()

    assert process.exitcode == 0, "FIFO input blocked without a writer"
    assert "not a regular file" in result.get(timeout=1)


def test_get_verification_ca_file_resolves_relative_to_config(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    ca_file = tmp_path / "ca" / "internal-ca.pem"
    ca_file.parent.mkdir()
    ca_file.write_text("public CA placeholder", encoding="ascii")
    calls = []

    monkeypatch.setattr(
        checker,
        "create_client_tls_context",
        lambda *, cadata: calls.append(cadata) or object(),
    )

    result = checker.get_verification_ca_file(
        {"verification": {"ca_file": "ca/internal-ca.pem"}},
        config_file,
    )

    assert result.path == ca_file
    assert result.pem == b"public CA placeholder"
    assert calls == ["public CA placeholder"]


def test_get_verification_ca_file_rejects_missing_file(tmp_path):
    with pytest.raises(ValueError, match="not found"):
        checker.get_verification_ca_file(
            {"verification": {"ca_file": "missing.pem"}},
            tmp_path / "config.toml",
        )


def test_get_verification_ca_file_rejects_malformed_trust(tmp_path):
    ca_file = tmp_path / "invalid-ca.pem"
    ca_file.write_bytes(b"not a certificate")

    with pytest.raises(ValueError, match="cannot be loaded as a CA file"):
        checker.get_verification_ca_file(
            {"verification": {"ca_file": str(ca_file)}},
            tmp_path / "config.toml",
        )


def test_capture_verification_ca_reports_read_failure_without_contents(
    monkeypatch, tmp_path
):
    class UnreadableCA:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, size):
            assert size == checker.MAX_VERIFICATION_CA_FILE_BYTES + 1
            raise OSError("synthetic private detail")

    monkeypatch.setattr(
        checker, "open_secure_file", lambda *args, **kwargs: UnreadableCA()
    )

    with pytest.raises(
        ValueError, match="verification.ca_file cannot be read"
    ) as raised:
        checker.capture_verification_ca(tmp_path / "ca.pem")

    assert "synthetic private detail" not in str(raised.value)


@pytest.mark.parametrize(
    ("mode", "message"),
    [(0o620, "group-writable"), (0o602, "world-writable")],
)
def test_get_verification_ca_file_rejects_unsafe_write_permissions(
    tmp_path, mode, message
):
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("public CA placeholder", encoding="ascii")
    ca_file.chmod(mode)

    with pytest.raises(ValueError, match=message):
        checker.get_verification_ca_file(
            {"verification": {"ca_file": str(ca_file)}},
            tmp_path / "config.toml",
        )


def test_get_verification_ca_file_rejects_symlink(tmp_path):
    target = tmp_path / "ca.target.pem"
    target.write_text("public CA placeholder", encoding="ascii")
    link = tmp_path / "ca.pem"
    link.symlink_to(target)

    with pytest.raises(ValueError, match="symbolic link"):
        checker.get_verification_ca_file(
            {"verification": {"ca_file": str(link)}},
            tmp_path / "config.toml",
        )


def test_invalid_install_config_fails_before_credentials(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    certificate_file = tmp_path / "certificate.pem"
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate_file.write_text(certificate_pem, encoding="ascii")
    config_file.write_text(signing_config_text(), encoding="utf-8")
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--install-certificate",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-input",
            str(certificate_file),
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )

    assert checker.main() == checker.EXIT_ERROR


def test_malformed_certificate_input_fails_before_credentials(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    certificate_file = tmp_path / "certificate.pem"
    certificate_file.write_text("not a certificate", encoding="ascii")
    config_file.write_text(
        signing_config_text() + '\n\n[verification]\nca_file = "public-ca.pem"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--install-certificate",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-input",
            str(certificate_file),
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda *args: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )

    assert checker.main() == checker.EXIT_ERROR


class FakeInstallConnection:
    def __init__(
        self,
        csr_pem,
        *,
        paste_prompt=checker.CERTIFICATE_PASTE_PROMPT,
        replacement_prompt=checker.CERTIFICATE_REPLACEMENT_PROMPT,
        post_summary="webcert2027 Web 2027/02/02 webprofile2026\n",
        details_output=(
            "Certificate Detail:\n"
            "Version: 3 (0x2)\n"
            "Serial Number: 01:23:45:67\n"
            "Signature Algorithm: sha256WithRSAEncryption\n"
        ),
        context_exit_error=None,
    ):
        self.csr_pem = csr_pem
        self.paste_prompt = paste_prompt
        self.replacement_prompt = replacement_prompt
        self.post_summary = post_summary
        self.details_output = details_output
        self.context_exit_error = context_exit_error
        self.commands = []
        self.interactions = []
        self.channel_writes = []
        self.channel_output = ""
        self.summary_calls = 0
        self.entered_config_mode = False
        self.exited_config_mode = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self.context_exit_error is not None:
            raise self.context_exit_error
        return False

    def send_command(self, command, **kwargs):
        self.commands.append(command)
        if command == "show crypto pki local-certificate summary":
            self.summary_calls += 1
            if self.summary_calls <= 2:
                return "webcert2027 Web CSR webprofile2026\n"
            return self.post_summary
        if command == "show crypto pki local-certificate webcert2027":
            if self.summary_calls == 1:
                return f"Certificate request:\n{self.csr_pem}"
            return self.details_output
        raise AssertionError(f"Unexpected command: {command}")

    def config_mode(self):
        self.entered_config_mode = True

    def exit_config_mode(self):
        self.exited_config_mode = True

    def send_command_timing(self, command, **kwargs):
        self.commands.append(command)
        self.interactions.append(("send_command_timing", command))
        if command == "crypto pki install-signed-certificate":
            return self.paste_prompt
        if command == "y":
            return "Certificate installed"
        raise AssertionError(f"Unexpected timing command: {command}")

    def write_channel(self, data):
        self.commands.append(data)
        self.interactions.append(("write_channel", data))
        self.channel_writes.append(data)

        if len(self.channel_writes) == 1:
            self.channel_output = ""
        elif len(self.channel_writes) == 2 and data == "\n":
            self.channel_output = self.replacement_prompt
        else:
            raise AssertionError(f"Unexpected channel write: {data!r}")

    def read_channel_timing(self, **kwargs):
        output = self.channel_output
        self.interactions.append(("read_channel_timing", output))
        self.channel_output = ""
        return output


@pytest.mark.parametrize(
    ("stage", "limit"),
    [
        ("paste", checker.MAX_INSTALL_PROMPT_OUTPUT_BYTES),
        ("replacement", checker.MAX_INSTALL_PROMPT_OUTPUT_BYTES),
        ("confirmation", checker.MAX_INSTALL_CONFIRM_OUTPUT_BYTES),
        ("post_summary", checker.MAX_CERTIFICATE_SUMMARY_OUTPUT_BYTES),
        ("details", checker.MAX_CERTIFICATE_DETAIL_OUTPUT_BYTES),
    ],
)
def test_f09d_install_output_bounds_preserve_ambiguous_state(stage, limit):
    connection = FakeInstallConnection(make_test_csr())
    connection.summary_calls = 1
    if stage == "paste":
        connection.paste_prompt = "X" * (limit + 1)
    elif stage == "replacement":
        connection.replacement_prompt = "X" * (limit + 1)
    elif stage == "confirmation":
        original = connection.send_command_timing

        def command(command, **kwargs):
            return "X" * (limit + 1) if command == "y" else original(command, **kwargs)

        connection.send_command_timing = command
    elif stage == "post_summary":
        connection.post_summary = "X" * (limit + 1)
    else:
        connection.details_output = "X" * (limit + 1)

    with pytest.raises(checker.CertificateInstallationAttemptError) as raised:
        checker.install_signed_certificate(
            connection, "webcert2027", "PUBLIC CERT", "webprofile2026"
        )
    assert "may already have changed" in str(raised.value)
    assert "X" * 100 not in str(raised.value)


@pytest.mark.parametrize(
    ("stage", "limit"),
    [
        ("paste", checker.MAX_INSTALL_PROMPT_OUTPUT_BYTES),
        ("replacement", checker.MAX_INSTALL_PROMPT_OUTPUT_BYTES),
        ("confirmation", checker.MAX_INSTALL_CONFIRM_OUTPUT_BYTES),
        ("post_summary", checker.MAX_CERTIFICATE_SUMMARY_OUTPUT_BYTES),
        ("details", checker.MAX_CERTIFICATE_DETAIL_OUTPUT_BYTES),
    ],
)
def test_f09d_install_output_exact_limit_is_accepted(stage, limit):
    connection = FakeInstallConnection(make_test_csr())
    connection.summary_calls = 1
    if stage == "paste":
        tail = checker.CERTIFICATE_PASTE_PROMPT
        connection.paste_prompt = "X" * (limit - len(tail)) + tail
    elif stage == "replacement":
        tail = checker.CERTIFICATE_REPLACEMENT_PROMPT
        connection.replacement_prompt = "X" * (limit - len(tail)) + tail
    elif stage == "confirmation":
        original = connection.send_command_timing

        def command(command, **kwargs):
            return "X" * limit if command == "y" else original(command, **kwargs)

        connection.send_command_timing = command
    elif stage == "post_summary":
        tail = connection.post_summary
        connection.post_summary = "X" * (limit - len(tail) - 1) + "\n" + tail
    else:
        tail = connection.details_output
        connection.details_output = "X" * (limit - len(tail) - 1) + "\n" + tail
    checker.install_signed_certificate(
        connection, "webcert2027", "PUBLIC CERT", "webprofile2026"
    )


def test_f09d_install_precheck_summary_rejects_before_mutation():
    connection = FakeInstallConnection(make_test_csr())
    connection.send_command = lambda *args, **kwargs: "MARKER" * 12000
    with pytest.raises(
        ValueError, match="certificate summary output exceeds"
    ) as raised:
        checker.install_signed_certificate(
            connection, "webcert2027", "PUBLIC CERT", "webprofile2026"
        )
    assert not isinstance(raised.value, checker.CertificateInstallationAttemptError)
    assert not connection.entered_config_mode
    assert "MARKER" not in str(raised.value)


@pytest.fixture
def accepted_preinstall_trust(monkeypatch):
    monkeypatch.setattr(
        checker,
        "verify_issued_certificate_trust",
        lambda *args: None,
    )


def test_wrong_ca_fails_before_any_installation_command(monkeypatch, tmp_path):
    trusted_key, trusted_ca = make_test_ca("Trusted Test CA")
    unexpected_key, unexpected_ca = make_test_ca("Unexpected Test CA")
    csr_pem, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        issuer_certificate=unexpected_ca,
        issuer_signing_key=unexpected_key,
    )
    switch = make_config()["switches"][0]
    certificate = checker.validate_issued_certificate(
        certificate_pem,
        csr,
        switch,
        397,
        digest="sha256",
    )
    assert certificate.issuer == unexpected_ca.subject
    assert checker._public_key_bytes(
        trusted_key.public_key()
    ) != checker._public_key_bytes(unexpected_key.public_key())

    ca_file = write_test_ca_bundle(tmp_path / "ca.pem", trusted_ca)
    connection = FakeInstallConnection(csr_pem)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="pre-install trust verification"):
        checker.install_pending_certificate(
            switch,
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            checker.capture_verification_ca(ca_file),
            digest="sha256",
        )

    assert not connection.entered_config_mode
    assert all(command.startswith("show ") for command in connection.commands)


def test_invalid_signature_with_trusted_issuer_name_fails_before_installation(
    monkeypatch, tmp_path
):
    _, trusted_ca = make_test_ca("Trusted Test CA")
    wrong_signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr_pem, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        issuer_certificate=trusted_ca,
        issuer_signing_key=wrong_signing_key,
    )
    switch = make_config()["switches"][0]
    certificate = checker.validate_issued_certificate(
        certificate_pem,
        csr,
        switch,
        397,
        digest="sha256",
    )
    assert certificate.issuer == trusted_ca.subject

    ca_file = write_test_ca_bundle(tmp_path / "ca.pem", trusted_ca)
    connection = FakeInstallConnection(csr_pem)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="pre-install trust verification"):
        checker.install_pending_certificate(
            switch,
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            checker.capture_verification_ca(ca_file),
            digest="sha256",
        )

    assert not connection.entered_config_mode
    assert all(command.startswith("show ") for command in connection.commands)


def test_fake_aruba_requires_blank_line_after_normally_terminated_pem():
    csr_pem, _, certificate_pem = make_test_identity_and_certificate()
    connection = FakeInstallConnection(csr_pem)

    assert certificate_pem.endswith("\n")
    assert not certificate_pem.endswith("\n\n")

    connection.write_channel(certificate_pem)

    assert connection.read_channel_timing() == ""

    connection.write_channel("\n")

    assert connection.read_channel_timing() == checker.CERTIFICATE_REPLACEMENT_PROMPT


def test_install_pending_certificate_accepts_real_detail_shape_and_uses_guarded_interaction(
    monkeypatch, accepted_preinstall_trust
):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    connection = FakeInstallConnection(csr_pem)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    checker.install_pending_certificate(
        make_config()["switches"][0],
        "username",
        "password",
        "webcert2027",
        certificate_pem,
        make_csr_settings(),
        397,
        synthetic_ca_snapshot(),
        digest="sha256",
    )

    assert connection.entered_config_mode
    assert connection.exited_config_mode
    assert "Certificate Detail:" in connection.details_output
    assert "webcert2027" not in connection.details_output
    assert connection.commands == [
        "show crypto pki local-certificate summary",
        "show crypto pki local-certificate webcert2027",
        "show crypto pki local-certificate summary",
        "crypto pki install-signed-certificate",
        certificate_pem,
        "\n",
        "y",
        "show crypto pki local-certificate summary",
        "show crypto pki local-certificate webcert2027",
    ]
    assert connection.channel_writes == [certificate_pem, "\n"]
    assert connection.interactions[1:5] == [
        ("write_channel", certificate_pem),
        ("write_channel", "\n"),
        ("read_channel_timing", checker.CERTIFICATE_REPLACEMENT_PROMPT),
        ("send_command_timing", "y"),
    ]
    forbidden_patterns = (
        r"\bwrite\s+memory\b",
        r"\bsave\b",
        r"\breboot\b",
        r"\breload\b",
        r"\bclear\b",
        r"\bdelete\b",
        r"\bcreate-csr\b",
    )
    commands_without_pem = [
        command for command in connection.commands if command != certificate_pem
    ]
    for command in commands_without_pem:
        assert all(
            re.search(pattern, command, re.IGNORECASE) is None
            for pattern in forbidden_patterns
        )


def prepare_explicit_install(
    monkeypatch, tmp_path, live_verifier, *, trusted_issuer=True, not_before=None
):
    trusted_key, trusted_ca = make_test_ca("Trusted Test CA")
    issuer_key = trusted_key
    issuer_certificate = trusted_ca
    if not trusted_issuer:
        issuer_key, issuer_certificate = make_test_ca("Unexpected Test CA")
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=not_before or datetime.now(UTC) - timedelta(minutes=1),
        issuer_certificate=issuer_certificate,
        issuer_signing_key=issuer_key,
    )
    ca_file = write_test_ca_bundle(tmp_path / "public-ca.pem", trusted_ca)
    certificate_file = tmp_path / "certificate.pem"
    certificate_file.write_text(certificate_pem, encoding="ascii")
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        signing_config_text() + f'\n\n[verification]\nca_file = "{ca_file}"\n',
        encoding="utf-8",
    )
    connection = FakeInstallConnection(csr_pem)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: ("username", "password"),
    )
    monkeypatch.setattr(checker, "verify_live_https_certificate", live_verifier)
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--install-certificate",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-input",
            str(certificate_file),
        ],
    )
    return connection, ca_file


def test_explicit_install_trust_success_still_invokes_live_https(monkeypatch, tmp_path):
    live_calls = []
    connection, ca_file = prepare_explicit_install(
        monkeypatch,
        tmp_path,
        lambda *args: live_calls.append(args),
    )
    ca_opens = []
    original_open = checker.open_secure_file
    original_verify = checker.verify_issued_certificate_trust
    preinstall_snapshots = []

    def record_open(path, *, source_name, **kwargs):
        if source_name == "verification.ca_file":
            ca_opens.append(path)
        return original_open(path, source_name=source_name, **kwargs)

    def record_preinstall(certificate, switch, snapshot):
        preinstall_snapshots.append(snapshot)
        return original_verify(certificate, switch, snapshot)

    monkeypatch.setattr(checker, "open_secure_file", record_open)
    monkeypatch.setattr(checker, "verify_issued_certificate_trust", record_preinstall)

    assert checker.main() == checker.EXIT_OK
    assert connection.entered_config_mode
    assert "crypto pki install-signed-certificate" in connection.commands
    assert len(live_calls) == 1
    assert live_calls[0][0] == make_config()["switches"][0]
    assert isinstance(live_calls[0][1], checker.VerificationCASnapshot)
    assert live_calls[0][1].path == ca_file
    assert ca_opens == [ca_file]
    assert preinstall_snapshots[0] is live_calls[0][1]


def test_staged_install_accepts_old_valid_leaf(monkeypatch, tmp_path):
    live_calls = []
    connection, _ = prepare_explicit_install(
        monkeypatch,
        tmp_path,
        lambda *args: live_calls.append(args),
        not_before=datetime.now(UTC) - timedelta(days=1),
    )
    assert checker.main() == checker.EXIT_OK
    assert connection.entered_config_mode
    assert len(live_calls) == 1


def test_explicit_install_live_https_failure_remains_post_install(
    monkeypatch, tmp_path, capsys
):
    live_calls = []

    def fail_live_verification(*args):
        live_calls.append(args)
        raise ValueError("simulated live verification failure")

    connection, _ = prepare_explicit_install(
        monkeypatch,
        tmp_path,
        fail_live_verification,
    )

    assert checker.main() == checker.EXIT_ERROR
    error_output = capsys.readouterr().err
    assert connection.entered_config_mode
    assert "y" in connection.commands
    assert len(live_calls) == 1
    assert "Post-install HTTPS verification failed" in error_output
    assert "may already be active" in error_output
    assert "Pre-install failure" not in error_output


def test_explicit_install_wrong_ca_is_preinstall_and_skips_live_https(
    monkeypatch, tmp_path, capsys
):
    live_calls = []
    connection, _ = prepare_explicit_install(
        monkeypatch,
        tmp_path,
        lambda *args: live_calls.append(args),
        trusted_issuer=False,
    )

    assert checker.main() == checker.EXIT_ERROR
    error_output = capsys.readouterr().err
    assert not connection.entered_config_mode
    assert all(command.startswith("show ") for command in connection.commands)
    assert live_calls == []
    assert "Pre-install failure; the switch has not been modified" in error_output
    assert "pre-install trust verification" in error_output
    assert "Post-install HTTPS verification failed" not in error_output


def test_explicit_install_preinstall_error_and_lock_release_failure(
    monkeypatch, tmp_path, capsys
):
    live_calls = []
    connection, _ = prepare_explicit_install(
        monkeypatch,
        tmp_path,
        lambda *args: live_calls.append(args),
        trusted_issuer=False,
    )
    original_install = checker.install_pending_certificate

    with monkeypatch.context() as close_patch:

        def install_then_fail_lock_close(*args, **kwargs):
            try:
                return original_install(*args, **kwargs)
            finally:
                fail_next_lock_close(close_patch)

        monkeypatch.setattr(
            checker, "install_pending_certificate", install_then_fail_lock_close
        )
        result = checker.main()

    error_output = capsys.readouterr().err
    assert result == checker.EXIT_ERROR
    assert not connection.entered_config_mode
    assert all(command.startswith("show ") for command in connection.commands)
    assert live_calls == []
    assert "Pre-install failure; the switch has not been modified" in error_output
    assert "pre-install trust verification" in error_output
    assert "lifecycle lock release also failed" in error_output
    assert "Inspect local lifecycle lock state before retry" in error_output
    assert "device state may have changed" not in error_output.lower()


@pytest.mark.parametrize(
    "expected_prompt",
    [checker.CERTIFICATE_PASTE_PROMPT, checker.CERTIFICATE_REPLACEMENT_PROMPT],
)
def test_expected_prompt_accepts_command_echo_and_trailing_whitespace(expected_prompt):
    response = f"command echo\r\nInformational text\r\n{expected_prompt}\r\n\r\n"

    assert checker._ends_with_expected_prompt(response, expected_prompt)


@pytest.mark.parametrize(
    "paste_prompt",
    [
        f"Error: rejected input\n{checker.CERTIFICATE_PASTE_PROMPT}",
        f"{checker.CERTIFICATE_PASTE_PROMPT}\nUnexpected follow-up text",
    ],
)
def test_bad_paste_prompt_never_sends_certificate(
    monkeypatch, accepted_preinstall_trust, paste_prompt
):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    connection = FakeInstallConnection(csr_pem, paste_prompt=paste_prompt)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(
        checker.CertificateInstallationAttemptError,
        match="certificate-paste prompt",
    ):
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )

    assert connection.exited_config_mode
    assert certificate_pem not in connection.commands
    assert connection.channel_writes == []
    assert "y" not in connection.commands


@pytest.mark.parametrize(
    "replacement_prompt",
    [
        "",
        f"Error: rejected certificate\n{checker.CERTIFICATE_REPLACEMENT_PROMPT}",
        f"{checker.CERTIFICATE_REPLACEMENT_PROMPT}\nUnexpected follow-up text",
    ],
)
def test_bad_replacement_prompt_never_sends_confirmation(
    monkeypatch, accepted_preinstall_trust, replacement_prompt
):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    connection = FakeInstallConnection(
        csr_pem,
        replacement_prompt=replacement_prompt,
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(
        checker.CertificateInstallationAttemptError,
        match="confirmation was not sent",
    ):
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )

    assert connection.exited_config_mode
    assert certificate_pem in connection.commands
    assert connection.channel_writes == [certificate_pem, "\n"]
    assert "y" not in connection.commands


@pytest.mark.parametrize(
    "certificate_kwargs",
    [
        {"certificate_key_matches": False},
        {"common_name": "wrong.example.com"},
        {"dns_names": ()},
        {"eku": (ExtendedKeyUsageOID.SERVER_AUTH,)},
        {"key_usage": {"digital_signature": False}},
        {"signature_hash": hashes.SHA384()},
        {"lifetime_days": 398},
    ],
)
def test_certificate_validation_failure_sends_no_configuration_command(
    monkeypatch, certificate_kwargs
):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1),
        **certificate_kwargs,
    )
    connection = FakeInstallConnection(csr_pem)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError):
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )

    assert not connection.entered_config_mode
    assert all(command.startswith("show ") for command in connection.commands)


def test_installed_certificate_name_is_rejected_before_config_mode(monkeypatch):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    connection = FakeInstallConnection(csr_pem)
    connection.summary_calls = 2
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="installed; expected a pending CSR"):
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )

    assert not connection.entered_config_mode


@pytest.mark.parametrize(
    ("post_summary", "message"),
    [
        ("webcert2027 Web CSR webprofile2026\n", "still shown"),
        ("webcert2027 Client 2027/02/02 webprofile2026\n", "usage Client"),
        ("webcert2027 Web 2027/02/02 changedprofile\n", "profile changed"),
    ],
)
def test_post_install_summary_must_show_installed_web_certificate(
    monkeypatch, accepted_preinstall_trust, post_summary, message
):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    connection = FakeInstallConnection(csr_pem, post_summary=post_summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.CertificateInstallationAttemptError, match=message):
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )


@pytest.mark.parametrize(
    "details_output",
    [
        "Error: certificate unavailable\nCertificate Detail:\n",
        "Version: 3 (0x2)\nSerial Number: 01:23:45:67\n",
    ],
)
def test_post_install_detail_rejects_cli_errors_or_missing_success_marker(
    monkeypatch, accepted_preinstall_trust, details_output
):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    connection = FakeInstallConnection(csr_pem, details_output=details_output)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(
        checker.CertificateInstallationAttemptError,
        match="detailed switch output",
    ):
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )


@pytest.mark.parametrize(
    "context_exit_error",
    [OSError("SSH close failed"), ValueError("SSH close failed")],
    ids=["oserror", "valueerror"],
)
def test_context_exit_error_after_install_is_post_install_failure(
    monkeypatch, accepted_preinstall_trust, context_exit_error
):
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    connection = FakeInstallConnection(
        csr_pem,
        context_exit_error=context_exit_error,
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.CertificateInstallationAttemptError) as raised:
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )

    assert "may already have changed the switch" in str(raised.value)
    assert "y" in connection.commands
    assert connection.summary_calls == 3


def test_context_exit_oserror_cannot_reach_main_pre_install_path(
    monkeypatch, accepted_preinstall_trust, tmp_path, capsys
):
    config_file = tmp_path / "config.toml"
    certificate_file = tmp_path / "certificate.pem"
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=datetime.now(UTC) - timedelta(minutes=1)
    )
    certificate_file.write_text(certificate_pem, encoding="ascii")
    config_file.write_text(
        signing_config_text() + '\n\n[verification]\nca_file = "public-ca.pem"\n',
        encoding="utf-8",
    )
    connection = FakeInstallConnection(
        csr_pem,
        context_exit_error=OSError("SSH close failed"),
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda *args: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--install-certificate",
            "--switch",
            "EXAMPLE-SWITCH",
            "--certificate-name",
            "webcert2027",
            "--certificate-input",
            str(certificate_file),
        ],
    )

    assert checker.main() == checker.EXIT_ERROR
    error_output = capsys.readouterr().err
    assert "Post-install failure" in error_output
    assert "may already have changed the switch" in error_output
    assert "Pre-install failure" not in error_output


@pytest.mark.parametrize(
    "pre_install_error",
    [OSError("SSH open failed"), ValueError("SSH open failed")],
    ids=["oserror", "valueerror"],
)
def test_pre_install_valueerror_and_oserror_remain_safe(monkeypatch, pre_install_error):
    def fail_connection(**kwargs):
        raise pre_install_error

    monkeypatch.setattr(checker, "ConnectHandler", fail_connection)

    with pytest.raises(type(pre_install_error)) as raised:
        checker.install_pending_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            "webcert2027",
            "not reached",
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
        )

    assert not isinstance(raised.value, checker.CertificateInstallationAttemptError)


class FakeTLSSocket:
    def __init__(self, peer_der=None):
        self.peer_der = peer_der

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def getpeercert(self, *, binary_form):
        assert binary_form is True
        return self.peer_der


class FakeTCPSocket:
    def __init__(self, result=None):
        self.result = result
        self.timeouts = []
        self.addresses = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def settimeout(self, value):
        self.timeouts.append(value)

    def connect(self, address):
        self.addresses.append(address)
        if isinstance(self.result, Exception):
            raise self.result


class FakeMonotonicClock:
    def __init__(self, now=0):
        self.now = now
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class FakeVerifyingSSLContext:
    check_hostname = True
    verify_mode = checker.ssl.CERT_REQUIRED
    minimum_version = checker.ssl.TLSVersion.TLSv1_2
    maximum_version = checker.ssl.TLSVersion.MAXIMUM_SUPPORTED

    def __init__(self, tls_results):
        self.tls_results = iter(tls_results)
        self.wrap_calls = []

    def wrap_socket(self, tcp_socket, *, server_hostname):
        self.wrap_calls.append((tcp_socket, server_hostname))
        result = next(self.tls_results)
        if isinstance(result, Exception):
            raise result
        return FakeTLSSocket(result)


@pytest.fixture
def secure_ca_file(tmp_path):
    ca_file = tmp_path / "public-ca.pem"
    ca_file.write_text("public CA placeholder", encoding="ascii")
    ca_file.chmod(0o600)
    return checker.capture_verification_ca(ca_file)


@pytest.fixture
def live_https_setup(monkeypatch):
    sockets = []
    monkeypatch.setattr(
        checker,
        "_resolve_live_https_addresses",
        lambda host, deadline: [(checker.socket.AF_INET, ("192.0.2.10", 443))],
    )

    def socket_factory(family, socktype):
        assert family == checker.socket.AF_INET
        assert socktype == checker.socket.SOCK_STREAM
        result = FakeTCPSocket()
        sockets.append(result)
        return result

    monkeypatch.setattr(checker.socket, "socket", socket_factory)
    return sockets


def test_verify_live_https_uses_verified_hostname_and_exact_der(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    expected_der = certificate.public_bytes(serialization.Encoding.DER)
    context = FakeVerifyingSSLContext([expected_der])
    context_calls = []
    monkeypatch.setattr(
        checker,
        "create_client_tls_context",
        lambda *, cadata: context_calls.append(cadata) or context,
    )

    checker.verify_live_https_certificate(
        make_config()["switches"][0],
        secure_ca_file,
        certificate,
    )

    assert context_calls == ["public CA placeholder"]
    assert live_https_setup[0].addresses == [("192.0.2.10", 443)]
    assert 0 < live_https_setup[0].timeouts[0] <= 5
    assert context.wrap_calls == [(live_https_setup[0], "switch.example.com")]
    assert context.check_hostname is True
    assert context.verify_mode == checker.ssl.CERT_REQUIRED
    assert context.minimum_version == checker.ssl.TLSVersion.TLSv1_2
    assert context.maximum_version == checker.ssl.TLSVersion.MAXIMUM_SUPPORTED


@pytest.mark.parametrize("host", ["192.0.2.10", "2001:db8::10"])
def test_verify_live_https_uses_ip_host_for_connection_and_identity(
    monkeypatch, secure_ca_file, host
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    expected_der = certificate.public_bytes(serialization.Encoding.DER)
    context = FakeVerifyingSSLContext([expected_der])
    connections = []
    monkeypatch.setattr(
        checker.ssl, "create_default_context", lambda *, cadata: context
    )

    def socket_factory(family, socktype):
        result = FakeTCPSocket()
        connections.append((family, socktype, result))
        return result

    monkeypatch.setattr(checker.socket, "socket", socket_factory)
    monkeypatch.setattr(
        checker.multiprocessing,
        "get_context",
        lambda method: pytest.fail("IP literal must not start DNS resolution"),
    )

    checker.verify_live_https_certificate(
        {"host": host, "additional_sans": ["alias.example.com"]},
        secure_ca_file,
        certificate,
    )

    assert connections[0][2].addresses == [
        (host, 443, 0, 0) if ":" in host else (host, 443)
    ]
    assert context.wrap_calls[0][1] == host


def test_verify_live_https_retries_until_expected_certificate_appears(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    expected_der = certificate.public_bytes(serialization.Encoding.DER)
    context = FakeVerifyingSSLContext([b"previous certificate", expected_der])
    sleep_calls = []
    monkeypatch.setattr(
        checker.ssl, "create_default_context", lambda *, cadata: context
    )
    monkeypatch.setattr(checker.time, "sleep", sleep_calls.append)

    checker.verify_live_https_certificate(
        make_config()["switches"][0],
        secure_ca_file,
        certificate,
        verification_window=30,
        retry_delay=2,
    )

    assert len(live_https_setup) == 2
    assert len(sleep_calls) == 1
    assert 0 < sleep_calls[0] <= 2


@pytest.mark.parametrize(
    "tls_result",
    [
        b"another valid certificate",
        checker.ssl.SSLCertVerificationError(1, "hostname or CA verification failed"),
    ],
)
def test_verify_live_https_rejects_wrong_or_unverified_certificate(
    monkeypatch, secure_ca_file, live_https_setup, tls_result
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    context = FakeVerifyingSSLContext([tls_result])
    monkeypatch.setattr(
        checker.ssl, "create_default_context", lambda *, cadata: context
    )

    class FakeClock:
        now = 0

        def monotonic(self):
            return self.now

        def sleep(self, seconds):
            self.now += seconds

    clock = FakeClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(checker.time, "sleep", clock.sleep)

    message = (
        "different valid certificate"
        if isinstance(tls_result, bytes)
        else "certificate or hostname verification failed"
    )
    with pytest.raises(ValueError, match=message):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
        )
    assert len(live_https_setup) == 1


def test_verify_live_https_retries_transient_connection_failure(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    expected_der = certificate.public_bytes(serialization.Encoding.DER)
    context = FakeVerifyingSSLContext([expected_der])
    monkeypatch.setattr(
        checker.ssl, "create_default_context", lambda *, cadata: context
    )

    original_socket = checker.socket.socket

    def socket_factory(family, socktype):
        result = original_socket(family, socktype)
        if len(live_https_setup) == 1:
            result.result = ConnectionRefusedError("restarting")
        return result

    monkeypatch.setattr(checker.socket, "socket", socket_factory)
    monkeypatch.setattr(checker.time, "sleep", lambda seconds: None)

    checker.verify_live_https_certificate(
        make_config()["switches"][0],
        secure_ca_file,
        certificate,
    )
    assert len(live_https_setup) == 2


@pytest.mark.parametrize(
    ("first_error", "second_allowed"),
    [
        (ConnectionRefusedError("restarting"), True),
        (PermissionError(errno.EACCES, "denied"), False),
    ],
)
def test_verify_live_https_classifies_each_address_before_fallback(
    monkeypatch, secure_ca_file, live_https_setup, first_error, second_allowed
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    expected_der = certificate.public_bytes(serialization.Encoding.DER)
    context = FakeVerifyingSSLContext([expected_der])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)
    monkeypatch.setattr(
        checker,
        "_resolve_live_https_addresses",
        lambda host, deadline: [
            (checker.socket.AF_INET, ("192.0.2.10", 443)),
            (checker.socket.AF_INET, ("192.0.2.11", 443)),
        ],
    )
    original_connect = FakeTCPSocket.connect

    def connect(self, address):
        if address[0] == "192.0.2.10":
            self.addresses.append(address)
            raise first_error
        original_connect(self, address)

    monkeypatch.setattr(FakeTCPSocket, "connect", connect)
    if second_allowed:
        checker.verify_live_https_certificate(
            make_config()["switches"][0], secure_ca_file, certificate
        )
        assert len(live_https_setup) == 2
        assert context.wrap_calls == [(live_https_setup[1], "switch.example.com")]
    else:
        with pytest.raises(ValueError, match="Live HTTPS connection failed"):
            checker.verify_live_https_certificate(
                make_config()["switches"][0], secure_ca_file, certificate
            )
        assert len(live_https_setup) == 1
        assert context.wrap_calls == []


def test_verify_live_https_all_addresses_retry_only_within_deadline(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(checker.time, "sleep", clock.sleep)
    monkeypatch.setattr(
        checker,
        "create_client_tls_context",
        lambda *, cadata: FakeVerifyingSSLContext([]),
    )
    monkeypatch.setattr(
        checker,
        "_resolve_live_https_addresses",
        lambda host, deadline: [
            (checker.socket.AF_INET, ("192.0.2.10", 443)),
            (checker.socket.AF_INET, ("192.0.2.11", 443)),
        ],
    )

    def refuse(self, address):
        self.addresses.append(address)
        raise ConnectionRefusedError("restarting")

    monkeypatch.setattr(FakeTCPSocket, "connect", refuse)
    with pytest.raises(ValueError, match="did not become ready"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
            retry_delay=0.6,
        )
    assert [item.addresses[0][0] for item in live_https_setup] == [
        "192.0.2.10",
        "192.0.2.11",
        "192.0.2.10",
        "192.0.2.11",
    ]
    assert clock.sleeps == pytest.approx([0.6, 0.4])


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"verification_window": 0}, "verification window"),
        ({"verification_window": -1}, "verification window"),
        ({"retry_delay": -1}, "retry delay"),
        ({"socket_timeout": 0}, "socket timeout"),
        ({"socket_timeout": float("inf")}, "socket timeout"),
        ({"verification_window": 10**1000}, "verification window"),
    ],
)
def test_verify_live_https_rejects_invalid_deadline_policy(
    secure_ca_file, kwargs, message
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    with pytest.raises(ValueError, match=message):
        checker.verify_live_https_certificate(
            make_config()["switches"][0], secure_ca_file, certificate, **kwargs
        )


def test_verify_live_https_clips_connect_and_handshake_to_remaining_time(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    expected = certificate.public_bytes(serialization.Encoding.DER)
    clock = FakeMonotonicClock()

    def resolve(host, deadline):
        clock.now = 8.8
        return [(checker.socket.AF_INET, ("192.0.2.10", 443))]

    monkeypatch.setattr(checker, "_resolve_live_https_addresses", resolve)
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    context = FakeVerifyingSSLContext([expected])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)
    original_connect = FakeTCPSocket.connect

    def slow_connect(self, address):
        original_connect(self, address)
        clock.now += 0.4

    monkeypatch.setattr(FakeTCPSocket, "connect", slow_connect)
    checker.verify_live_https_certificate(
        make_config()["switches"][0],
        secure_ca_file,
        certificate,
        verification_window=10,
        socket_timeout=5,
    )
    connect_timeout, handshake_timeout = live_https_setup[0].timeouts
    assert 1.1 < connect_timeout <= 1.2
    assert 0.7 < handshake_timeout <= 0.8


def test_verify_live_https_slow_connect_cannot_start_handshake_after_deadline(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    context = FakeVerifyingSSLContext([])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)

    def slow_connect(self, address):
        self.addresses.append(address)
        clock.now = 1.1

    monkeypatch.setattr(FakeTCPSocket, "connect", slow_connect)
    with pytest.raises(ValueError, match="did not become ready"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
        )
    assert live_https_setup[0].timeouts == [1]
    assert context.wrap_calls == []


def test_verify_live_https_clips_retry_sleep_and_stops_at_boundary(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(checker.time, "sleep", clock.sleep)
    context = FakeVerifyingSSLContext([b"old valid leaf"])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)

    with pytest.raises(ValueError, match="different valid certificate"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
            retry_delay=2,
        )
    assert clock.sleeps == [1]
    assert len(live_https_setup) == 1


def test_verify_live_https_accepts_expected_leaf_on_final_legal_attempt(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    expected = certificate.public_bytes(serialization.Encoding.DER)
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(checker.time, "sleep", clock.sleep)
    context = FakeVerifyingSSLContext([b"old valid leaf", expected])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)

    checker.verify_live_https_certificate(
        make_config()["switches"][0],
        secure_ca_file,
        certificate,
        verification_window=1,
        retry_delay=0.9,
    )
    assert len(live_https_setup) == 2
    assert clock.now == 0.9
    assert 0 < live_https_setup[1].timeouts[0] <= 0.1


def test_verify_live_https_rejects_expected_leaf_completed_after_deadline(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    expected = certificate.public_bytes(serialization.Encoding.DER)
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    context = FakeVerifyingSSLContext([expected])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)
    original_getpeercert = FakeTLSSocket.getpeercert

    def slow_getpeercert(self, *, binary_form):
        result = original_getpeercert(self, binary_form=binary_form)
        clock.now = 1.1
        return result

    monkeypatch.setattr(FakeTLSSocket, "getpeercert", slow_getpeercert)
    with pytest.raises(ValueError, match="did not become ready"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
        )
    assert len(live_https_setup) == 1


def test_verify_live_https_rejects_exact_leaf_compared_at_deadline(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    expected = certificate.public_bytes(serialization.Encoding.DER)
    clock = FakeMonotonicClock()
    comparisons = []

    class TimedPeerDER(bytes):
        def __eq__(self, other):
            comparisons.append(other)
            clock.now = 1
            return super().__eq__(other)

    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    context = FakeVerifyingSSLContext([TimedPeerDER(expected)])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)

    with pytest.raises(ValueError, match="verification deadline expired"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
        )
    assert comparisons == [expected]
    assert len(live_https_setup) == 1


def test_verify_live_https_connection_refusal_until_deadline(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(checker.time, "sleep", clock.sleep)
    monkeypatch.setattr(
        checker,
        "create_client_tls_context",
        lambda *, cadata: FakeVerifyingSSLContext([]),
    )

    def refuse(self, address):
        raise ConnectionRefusedError("restarting")

    monkeypatch.setattr(FakeTCPSocket, "connect", refuse)
    with pytest.raises(ValueError, match="did not become ready"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
            retry_delay=0.4,
        )
    assert len(live_https_setup) == 3
    assert clock.sleeps == [0.4, 0.4, pytest.approx(0.2)]


def test_verify_live_https_does_not_connect_after_resolution_uses_deadline(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(
        checker,
        "create_client_tls_context",
        lambda *, cadata: FakeVerifyingSSLContext([]),
    )

    def resolve(host, deadline):
        clock.now = deadline
        return [(checker.socket.AF_INET, ("192.0.2.10", 443))]

    monkeypatch.setattr(checker, "_resolve_live_https_addresses", resolve)
    with pytest.raises(ValueError, match="did not become ready"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
        )
    assert live_https_setup == []


def test_verify_live_https_tls_handshake_failures_are_hard_except_timeout(
    monkeypatch, secure_ca_file, live_https_setup
):
    _, _, pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(checker.time, "sleep", clock.sleep)
    context = FakeVerifyingSSLContext([checker.ssl.SSLError("bad handshake")])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)
    with pytest.raises(ValueError, match="TLS handshake failed"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0], secure_ca_file, certificate
        )
    assert len(live_https_setup) == 1
    assert clock.sleeps == []

    context = FakeVerifyingSSLContext([TimeoutError("slow handshake")])
    monkeypatch.setattr(checker, "create_client_tls_context", lambda *, cadata: context)
    with pytest.raises(ValueError, match="did not become ready"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            secure_ca_file,
            certificate,
            verification_window=1,
            retry_delay=2,
        )
    assert clock.sleeps == [1]


def test_verify_live_https_resolution_uses_deadline_and_kills_slow_worker(monkeypatch):
    clock = FakeMonotonicClock()
    monkeypatch.setattr(checker.time, "monotonic", clock.monotonic)

    class FakeConnection:
        def close(self):
            pass

        def poll(self, timeout):
            assert 0 < timeout <= 0.9
            clock.now += timeout
            return False

    class FakeProcess:
        pid = 123
        daemon = False
        killed = False

        def start(self):
            pass

        def is_alive(self):
            return not self.killed

        def kill(self):
            self.killed = True

        def join(self, timeout):
            assert timeout == checker.HTTPS_RESOLVER_CLEANUP_SECONDS

        def close(self):
            pass

    process = FakeProcess()

    class FakeContext:
        def Pipe(self, *, duplex):
            assert duplex is False
            return FakeConnection(), FakeConnection()

        def Process(self, *, target, args):
            assert target is checker._resolve_hostname_worker
            return process

    monkeypatch.setattr(
        checker.multiprocessing, "get_context", lambda name: FakeContext()
    )
    with pytest.raises(ValueError, match="resolution exceeded"):
        checker._resolve_live_https_addresses("switch.example.com", 1)
    assert process.killed
    assert process.daemon
    assert clock.now <= 1


def test_verify_live_https_resolution_skips_worker_after_deadline(monkeypatch):
    monkeypatch.setattr(checker.time, "monotonic", lambda: 1)
    monkeypatch.setattr(
        checker.multiprocessing,
        "get_context",
        lambda name: pytest.fail("No DNS process after the deadline"),
    )
    with pytest.raises(ValueError, match="resolution exceeded"):
        checker._resolve_live_https_addresses("switch.example.com", 1)


def test_verify_live_https_rejects_ca_path_before_ssl(monkeypatch, tmp_path):
    _, _, certificate_pem = make_test_identity_and_certificate()
    certificate = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    ca_file = tmp_path / "public-ca.pem"
    ca_file.write_text("public CA placeholder", encoding="ascii")
    monkeypatch.setattr(
        checker.ssl,
        "create_default_context",
        lambda **kwargs: pytest.fail("CA pathname must not reach SSL"),
    )

    with pytest.raises(ValueError, match="snapshot"):
        checker.verify_live_https_certificate(
            make_config()["switches"][0],
            ca_file,
            certificate,
        )


def make_renew_args(**overrides):
    values = {
        "generate_csr": False,
        "retrieve_csr": False,
        "sign_csr": False,
        "install_certificate": False,
        "renew": True,
        "switch_name": "EXAMPLE-SWITCH",
        "certificate_name": None,
        "csr_output": None,
        "certificate_output": None,
        "certificate_input": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_renew_requires_switch():
    with pytest.raises(ValueError, match="--renew requires --switch"):
        checker.validate_cli_args(make_renew_args(switch_name=None))


@pytest.mark.parametrize(
    "staged_operation",
    ["generate_csr", "retrieve_csr", "sign_csr", "install_certificate"],
)
def test_renew_is_mutually_exclusive_with_staged_operations(staged_operation):
    args = make_renew_args()
    setattr(args, staged_operation, True)

    with pytest.raises(ValueError, match="mutually exclusive"):
        checker.validate_cli_args(args)


@pytest.mark.parametrize(
    ("field", "value", "option"),
    [
        ("certificate_name", "manual-name", "--certificate-name"),
        ("csr_output", Path("request.pem"), "--csr-output"),
        ("certificate_output", Path("certificate.pem"), "--certificate-output"),
        ("certificate_input", Path("certificate.pem"), "--certificate-input"),
    ],
)
def test_renew_rejects_staged_file_and_name_options(field, value, option):
    with pytest.raises(ValueError, match=f"does not accept {option}"):
        checker.validate_cli_args(make_renew_args(**{field: value}))


def make_renew_due_args(**overrides):
    values = {
        "generate_csr": False,
        "retrieve_csr": False,
        "sign_csr": False,
        "install_certificate": False,
        "renew": False,
        "renew_due": True,
        "switch_name": None,
        "certificate_name": None,
        "csr_output": None,
        "certificate_output": None,
        "certificate_input": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.mark.parametrize("switch_name", [None, "EXAMPLE-SWITCH"])
def test_renew_due_accepts_with_or_without_switch(switch_name):
    checker.validate_cli_args(make_renew_due_args(switch_name=switch_name))


@pytest.mark.parametrize(
    "other_operation",
    [
        "renew",
        "generate_csr",
        "retrieve_csr",
        "sign_csr",
        "install_certificate",
    ],
)
def test_renew_due_is_mutually_exclusive_with_other_operations(other_operation):
    args = make_renew_due_args()
    setattr(args, other_operation, True)

    with pytest.raises(ValueError, match="mutually exclusive"):
        checker.validate_cli_args(args)


@pytest.mark.parametrize(
    ("field", "value", "option"),
    [
        ("certificate_name", "manual-name", "--certificate-name"),
        ("csr_output", Path("request.pem"), "--csr-output"),
        ("certificate_output", Path("certificate.pem"), "--certificate-output"),
        ("certificate_input", Path("certificate.pem"), "--certificate-input"),
    ],
)
def test_renew_due_rejects_staged_file_and_name_options(field, value, option):
    with pytest.raises(ValueError, match=f"--renew-due does not accept {option}"):
        checker.validate_cli_args(make_renew_due_args(**{field: value}))


def test_choose_renewal_name_starts_at_01_and_is_a_valid_identifier():
    result = checker.choose_renewal_certificate_name(
        "webcert-20260828-01 Web 2027/09/27 profile\n",
        now=datetime(2026, 8, 29, 12, tzinfo=UTC),
    )

    assert result == "webcert-20260829-01"
    assert checker.validate_cli_identifier(result, "certificate name") == result


def test_choose_renewal_name_skips_case_insensitive_non_web_collision():
    result = checker.choose_renewal_certificate_name(
        "WEBCERT-20260829-01 Client 2027/09/27 clientprofile\n",
        now=date(2026, 8, 29),
    )

    assert result == "webcert-20260829-02"


def test_choose_renewal_name_can_select_sequence_99():
    summary = "".join(
        f"webcert-20260829-{sequence:02d} Client 2027/09/27 profile\n"
        for sequence in range(1, 99)
    )

    assert (
        checker.choose_renewal_certificate_name(
            summary,
            now=date(2026, 8, 29),
        )
        == "webcert-20260829-99"
    )


def test_choose_renewal_name_fails_when_all_99_names_exist():
    summary = "".join(
        f"webcert-20260829-{sequence:02d} Any 2027/09/27 profile\n"
        for sequence in range(1, 100)
    )

    with pytest.raises(ValueError, match="All 99 renewal certificate names"):
        checker.choose_renewal_certificate_name(
            summary,
            now=date(2026, 8, 29),
        )


def test_choose_renewal_name_uses_utc_for_datetime_dependency():
    result = checker.choose_renewal_certificate_name(
        "",
        now=datetime.fromisoformat("2026-08-30T00:30:00+01:00"),
    )

    assert result == "webcert-20260829-01"


def test_renewal_preflight_is_read_only_and_records_state(monkeypatch):
    summary = "".join(
        [
            "webcert2026 Web 2027/09/27 webprofile2026\n",
            "webcert-20260829-01 Client 2027/09/27 clientprofile\n",
        ]
    )
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    result = checker.renewal_preflight(
        make_config()["switches"][0],
        "username",
        "password",
        now=date(2026, 8, 29),
    )

    assert result == {
        "active_certificate_name": "webcert2026",
        "ta_profile": "webprofile2026",
        "new_certificate_name": "webcert-20260829-02",
    }
    assert connection.commands == ["show crypto pki local-certificate summary"]
    assert not connection.entered_config_mode
    assert connection.timing_kwargs is None


def test_renewal_preflight_rejects_pending_web_csr(monkeypatch):
    summary = "".join(
        [
            "webcert2026 Web 2027/09/27 webprofile2026\n",
            "webcert2027 Web CSR webprofile2026\n",
        ]
    )
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.RenewalPreflightError, match="staged commands"):
        checker.renewal_preflight(
            make_config()["switches"][0],
            "username",
            "password",
            now=date(2026, 8, 29),
        )

    assert connection.commands == ["show crypto pki local-certificate summary"]
    assert not connection.entered_config_mode


def test_renewal_preflight_rejects_multiple_installed_web_certificates(monkeypatch):
    summary = "".join(
        [
            "webcert2026 Web 2027/09/27 webprofile2026\n",
            "webcert2027 Web 2028/09/27 webprofile2026\n",
        ]
    )
    connection = FakeCSRConnection(make_test_csr(), summary_output=summary)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(checker.RenewalPreflightError, match="2 installed"):
        checker.renewal_preflight(
            make_config()["switches"][0],
            "username",
            "password",
            now=date(2026, 8, 29),
        )

    assert not connection.entered_config_mode


def test_renew_certificate_composes_stages_in_order_without_files(monkeypatch):
    calls = []
    switch = make_config()["switches"][0]
    csr_settings = make_csr_settings()
    opnsense_settings = make_opnsense_settings()
    certificate_pem = "issued certificate PEM"
    certificate = object()
    ca_snapshot = synthetic_ca_snapshot()

    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: (
            calls.append(("preflight", args, kwargs))
            or {
                "active_certificate_name": "webcert2026",
                "ta_profile": "webprofile2026",
                "new_certificate_name": "webcert-20260829-01",
            }
        ),
    )
    monkeypatch.setattr(
        checker,
        "generate_csr",
        lambda *args: calls.append(("generate", args)) or "unpersisted CSR",
    )
    monkeypatch.setattr(
        checker,
        "sign_pending_csr",
        lambda *args, **kwargs: calls.append(("sign", args)) or certificate_pem,
    )
    monkeypatch.setattr(
        checker,
        "install_pending_certificate",
        lambda *args, **kwargs: calls.append(("install", args)) or certificate,
    )
    monkeypatch.setattr(
        checker,
        "verify_live_https_certificate",
        lambda *args: calls.append(("https", args)),
    )
    monkeypatch.setattr(
        checker,
        "write_or_print_csr",
        lambda *args: pytest.fail("CSR must not be written"),
    )
    monkeypatch.setattr(
        checker,
        "write_certificate",
        lambda *args: pytest.fail("certificate must not be written"),
    )

    result = checker.renew_certificate(
        switch,
        "username",
        "password",
        csr_settings,
        opnsense_settings,
        ca_snapshot,
        now=date(2026, 8, 29),
    )

    assert result == "webcert-20260829-01"
    assert [call[0] for call in calls] == [
        "preflight",
        "generate",
        "sign",
        "install",
        "https",
    ]
    assert calls[0][1] == (switch, "username", "password")
    assert calls[0][2] == {"now": date(2026, 8, 29)}
    for call in calls[1:4]:
        assert call[1][0:4] == (
            switch,
            "username",
            "password",
            "webcert-20260829-01",
        )
    assert calls[3][1][4] == certificate_pem
    assert calls[3][1][7] is ca_snapshot
    assert calls[4][1] == (switch, ca_snapshot, certificate)
    assert calls[4][1][1] is ca_snapshot


def test_renew_trust_failure_is_preinstall_and_skips_live_https(monkeypatch):
    calls = []
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "webcert2026",
            "ta_profile": "webprofile2026",
            "new_certificate_name": "webcert-20260829-01",
        },
    )
    monkeypatch.setattr(checker, "generate_csr", lambda *args: "CSR")
    monkeypatch.setattr(
        checker, "sign_pending_csr", lambda *args, **kwargs: "certificate"
    )

    def reject_untrusted_certificate(*args, **kwargs):
        calls.append(("install", args))
        raise ValueError("Issued certificate failed pre-install trust verification")

    monkeypatch.setattr(
        checker,
        "install_pending_certificate",
        reject_untrusted_certificate,
    )
    monkeypatch.setattr(
        checker,
        "verify_live_https_certificate",
        lambda *args: calls.append(("https", args)),
    )

    ca_file = synthetic_ca_snapshot()
    with pytest.raises(
        checker.CertificatePreInstallationError,
        match="pre-install trust verification",
    ):
        checker.renew_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            make_csr_settings(),
            make_opnsense_settings(),
            ca_file,
        )

    assert [call[0] for call in calls] == ["install"]
    assert calls[0][1][7] == ca_file


@pytest.mark.parametrize(
    ("failing_stage", "exception_type", "expected_calls"),
    [
        ("generate", checker.CSRGenerationError, ["preflight", "generate"]),
        ("sign", checker.CSRSigningError, ["preflight", "generate", "sign"]),
        (
            "install",
            checker.CertificateInstallationAttemptError,
            ["preflight", "generate", "sign", "install"],
        ),
        (
            "https",
            checker.LiveHTTPSVerificationError,
            ["preflight", "generate", "sign", "install", "https"],
        ),
    ],
)
def test_renew_certificate_stops_after_failed_stage(
    monkeypatch, failing_stage, exception_type, expected_calls
):
    calls = []

    def stage(name, result=None):
        def invoke(*args, **kwargs):
            calls.append(name)
            if name == failing_stage:
                if name == "generate":
                    raise checker.CSRGenerationError("generation failed")
                if name == "install":
                    raise checker.CertificateInstallationAttemptError(
                        "installation failed"
                    )
                raise ValueError(f"{name} failed")
            return result

        return invoke

    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        stage(
            "preflight",
            {
                "active_certificate_name": "webcert2026",
                "ta_profile": "webprofile2026",
                "new_certificate_name": "webcert-20260829-01",
            },
        ),
    )
    monkeypatch.setattr(checker, "generate_csr", stage("generate", "CSR"))
    monkeypatch.setattr(checker, "sign_pending_csr", stage("sign", "certificate"))
    monkeypatch.setattr(
        checker, "install_pending_certificate", stage("install", object())
    )
    monkeypatch.setattr(checker, "verify_live_https_certificate", stage("https"))

    with pytest.raises(exception_type):
        checker.renew_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )

    assert calls == expected_calls


def test_renew_certificate_preflight_failure_attempts_no_stage(monkeypatch):
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            checker.RenewalPreflightError("pending CSR exists")
        ),
    )
    for stage_name in (
        "generate_csr",
        "sign_pending_csr",
        "install_pending_certificate",
        "verify_live_https_certificate",
    ):
        monkeypatch.setattr(
            checker,
            stage_name,
            lambda *args, _stage_name=stage_name: pytest.fail(
                f"{_stage_name} must not run after a preflight failure"
            ),
        )

    with pytest.raises(checker.RenewalPreflightError):
        checker.renew_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )


@pytest.mark.parametrize(
    "sign_error",
    [
        ValueError("OPNsense unavailable"),
        SSHOutputLimitError("SSH read budget exceeded"),
        SSHBinaryPacketLimitError("SSH binary packet resource limit exceeded"),
    ],
)
def test_renew_signing_failure_reports_that_pending_csr_remains(
    monkeypatch, sign_error
):
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "webcert2026",
            "ta_profile": "webprofile2026",
            "new_certificate_name": "webcert-20260829-01",
        },
    )
    monkeypatch.setattr(checker, "generate_csr", lambda *args: "CSR")
    monkeypatch.setattr(
        checker,
        "sign_pending_csr",
        lambda *args, **kwargs: (_ for _ in ()).throw(sign_error),
    )
    monkeypatch.setattr(
        checker,
        "install_pending_certificate",
        lambda *args: pytest.fail("installation must not be attempted"),
    )

    with pytest.raises(checker.CSRSigningError, match="pending CSR remains"):
        checker.renew_certificate(
            make_config()["switches"][0],
            "username",
            "password",
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )


def renewal_config_text():
    return signing_config_text() + '\n\n[verification]\nca_file = "public-ca.pem"\n'


def test_renew_invalid_config_fails_before_credentials(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        renewal_config_text().replace('digest = "sha256"', 'digest = "sha1"'),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--switch",
            "EXAMPLE-SWITCH",
            "--renew",
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )

    assert checker.main() == checker.EXIT_ERROR


def test_renew_verification_ca_is_validated_before_credentials(monkeypatch, tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(renewal_config_text(), encoding="utf-8")
    calls = []
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--switch",
            "EXAMPLE-SWITCH",
            "--renew",
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda *args: calls.append("verification") or synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: calls.append("credentials") or ("username", "password"),
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args: calls.append("renewal"),
    )

    assert checker.main() == checker.EXIT_OK
    assert calls == ["verification", "credentials", "renewal"]


def test_renew_https_failure_returns_error_with_post_install_warning(
    monkeypatch, tmp_path, capsys
):
    config_file = tmp_path / "config.toml"
    config_file.write_text(renewal_config_text(), encoding="utf-8")
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--switch",
            "EXAMPLE-SWITCH",
            "--renew",
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda *args: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args: (_ for _ in ()).throw(
            checker.LiveHTTPSVerificationError("verification timed out")
        ),
    )

    assert checker.main() == checker.EXIT_ERROR
    error_output = capsys.readouterr().err
    assert "may already be active" in error_output
    assert "No automatic rollback" in error_output


def test_renew_post_attempt_generation_oserror_never_claims_no_pending_csr(
    monkeypatch, tmp_path, capsys
):
    config_file = tmp_path / "config.toml"
    config_file.write_text(renewal_config_text(), encoding="utf-8")
    connection = FakeCSRConnection(
        make_test_csr(),
        generation_error=OSError("channel failed"),
    )
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--config",
            str(config_file),
            "--switch",
            "EXAMPLE-SWITCH",
            "--renew",
        ],
    )
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda *args: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda *args: ("username", "password")
    )
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "webcert2026",
            "ta_profile": "webprofile2026",
            "new_certificate_name": "webcert-20260829-01",
        },
    )
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    monkeypatch.setattr(
        checker,
        "sign_pending_csr",
        lambda *args: pytest.fail("signing must not be attempted"),
    )

    assert checker.main() == checker.EXIT_ERROR
    error_output = capsys.readouterr().err
    assert "CSR creation was attempted" in error_output
    assert "pending CSR may remain" in error_output
    assert "no pending CSR was created" not in error_output


def make_multi_switch_config():
    config = make_config()
    config["switches"] = [
        {
            "name": "SWITCH-A",
            "host": "switch-a.example.com",
            "additional_sans": [],
        },
        {
            "name": "SWITCH-B",
            "host": "switch-b.example.com",
            "additional_sans": [],
        },
    ]
    config["csr"] = make_csr_settings()
    config["opnsense"] = make_opnsense_settings()
    config["verification"] = {"ca_file": "public-ca.pem"}
    return config


@pytest.mark.parametrize(
    ("exception", "expected_error"),
    [
        (
            checker.RenewalPreflightError("pending CSR"),
            "Error: Renewal preflight failed; no renewal change was attempted: "
            "pending CSR\n",
        ),
        (
            checker.CSRGenerationPreAttemptError("invalid settings"),
            "Error: CSR generation failed before CSR creation was attempted; no "
            "pending CSR was created: invalid settings\n",
        ),
        (
            checker.CSRGenerationError("pending CSR may remain"),
            "Error: pending CSR may remain\n"
            "CSR creation was attempted. No automatic cleanup was attempted; use "
            "the explicit staged commands for diagnosis or recovery.\n",
        ),
        (
            checker.CSRSigningError("signing failed"),
            "Error: CSR signing failed: signing failed\n"
            "No certificate installation or automatic OPNsense cleanup was "
            "attempted.\n",
        ),
        (
            checker.CertificatePreInstallationError("validation failed"),
            "Error: Certificate installation did not begin: validation failed\n"
            "No automatic rollback was attempted.\n",
        ),
        (
            checker.CertificateInstallationAttemptError("channel failed"),
            "Error: Post-install failure: channel failed\n"
            "No automatic rollback was attempted; inspect the switch manually.\n",
        ),
        (
            checker.LiveHTTPSVerificationError("timed out"),
            "Error: Post-install HTTPS verification failed. The certificate may "
            "already be active and requires manual investigation: timed out\n"
            "No automatic rollback was attempted.\n",
        ),
    ],
)
def test_explicit_renew_preserves_safety_messages(
    monkeypatch, capsys, exception, expected_error
):
    config = make_config()
    config["csr"] = make_csr_settings()
    config["opnsense"] = make_opnsense_settings()
    config["verification"] = {"ca_file": "public-ca.pem"}
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            "--switch",
            "EXAMPLE-SWITCH",
            "--renew",
        ],
    )
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args: (_ for _ in ()).throw(exception),
    )

    assert checker.main() == checker.EXIT_ERROR
    assert capsys.readouterr().err == expected_error


@pytest.mark.parametrize(
    ("statuses", "renewed_names", "exit_code", "summary_counts"),
    [
        ({"SWITCH-A": "ok", "SWITCH-B": "ok"}, [], checker.EXIT_OK, (2, 0, 0)),
        (
            {"SWITCH-A": "ok", "SWITCH-B": "renewal_due"},
            ["SWITCH-B"],
            checker.EXIT_OK,
            (1, 1, 0),
        ),
        (
            {"SWITCH-A": "renewal_due", "SWITCH-B": "ok"},
            ["SWITCH-A"],
            checker.EXIT_OK,
            (1, 1, 0),
        ),
        (
            {"SWITCH-A": "renewal_due", "SWITCH-B": "expired"},
            ["SWITCH-A", "SWITCH-B"],
            checker.EXIT_OK,
            (0, 2, 0),
        ),
        (
            {"SWITCH-A": "error", "SWITCH-B": "ok"},
            [],
            checker.EXIT_ERROR,
            (1, 0, 1),
        ),
    ],
)
def test_renew_due_orchestrates_and_summarizes_switches(
    monkeypatch,
    capsys,
    statuses,
    renewed_names,
    exit_code,
    summary_counts,
):
    switches = make_multi_switch_config()["switches"]
    credentials_calls = []
    check_calls = []
    renewal_calls = []

    def credentials(switch, config_file):
        credentials_calls.append(switch["name"])
        return f"user-{switch['name']}", f"password-{switch['name']}"

    def check(switch, username, password, warning_days):
        check_calls.append(switch["name"])
        assert username == f"user-{switch['name']}"
        assert password == f"password-{switch['name']}"
        assert warning_days == 30
        return statuses[switch["name"]]

    def renew(switch, username, password, *settings, **kwargs):
        renewal_calls.append(switch["name"])
        assert username == f"user-{switch['name']}"
        assert password == f"password-{switch['name']}"
        assert settings[-1] is ca_snapshot

    monkeypatch.setattr(checker, "get_switch_credentials", credentials)
    monkeypatch.setattr(checker, "check_switch", check)
    monkeypatch.setattr(checker, "renew_certificate", renew)
    ca_snapshot = synthetic_ca_snapshot()

    result = checker.renew_due_certificates(
        switches,
        Path("config.toml"),
        30,
        make_csr_settings(),
        make_opnsense_settings(),
        ca_snapshot,
    )

    assert result == exit_code
    assert credentials_calls == ["SWITCH-A", "SWITCH-B"]
    assert check_calls == ["SWITCH-A", "SWITCH-B"]
    assert renewal_calls == renewed_names
    healthy, renewed, errors = summary_counts
    output = capsys.readouterr().out
    assert "Renewal summary" in output
    assert "Switches processed: 2" in output
    assert f"Healthy:             {healthy}" in output
    assert f"Renewed:             {renewed}" in output
    assert f"Errors:              {errors}" in output


def test_renew_due_prints_start_before_switches_and_completion_in_summary(
    monkeypatch, capsys
):
    local_timezone = timezone(timedelta(hours=1), "BST")
    times = iter(
        (
            datetime(2026, 9, 9, 22, 30, 3, tzinfo=local_timezone),
            datetime(2026, 9, 9, 22, 30, 8, tzinfo=local_timezone),
        )
    )
    monkeypatch.setattr(checker, "get_local_time", lambda: next(times))
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("username", "password"),
    )

    def check(switch, *args):
        checker.print_switch_heading(switch)
        return "ok"

    monkeypatch.setattr(checker, "check_switch", check)
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args, **kwargs: pytest.fail(
            "A healthy certificate must not be renewed"
        ),
    )

    result = checker.renew_due_certificates(
        make_multi_switch_config()["switches"][:1],
        Path("config.toml"),
        30,
        make_csr_settings(),
        make_opnsense_settings(),
        synthetic_ca_snapshot(),
    )

    assert result == checker.EXIT_OK
    output = capsys.readouterr().out
    assert output.startswith(
        "Aruba certificate renewal check\n"
        "===============================\n"
        "Check started:    2026-09-09 22:30:03 BST\n"
    )
    assert output.index("Check started:") < output.index("SWITCH-A")
    assert "Switches processed: 1" in output
    assert "Healthy:             1" in output
    assert "Renewed:             0" in output
    assert "Errors:              0" in output
    assert output.endswith("Check completed:     2026-09-09 22:30:08 BST\n")


def test_renew_due_credential_failure_does_not_stop_later_switch(monkeypatch, capsys):
    switches = make_multi_switch_config()["switches"]
    checked = []
    renewed = []

    def credentials(switch, config_file):
        if switch["name"] == "SWITCH-A":
            raise ValueError("missing password file")
        return "user-b", "password-b"

    monkeypatch.setattr(checker, "get_switch_credentials", credentials)
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda switch, *args: checked.append(switch["name"]) or "renewal_due",
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda switch, *args, **kwargs: renewed.append(switch["name"]),
    )

    result = checker.renew_due_certificates(
        switches,
        Path("config.toml"),
        30,
        make_csr_settings(),
        make_opnsense_settings(),
        synthetic_ca_snapshot(),
    )

    assert result == checker.EXIT_ERROR
    assert checked == ["SWITCH-B"]
    assert renewed == ["SWITCH-B"]
    output = capsys.readouterr().out
    assert "Switches processed: 2" in output
    assert "Renewed:             1" in output
    assert "Errors:              1" in output


def test_renew_due_unexpected_credential_failure_is_sanitized_and_isolated(
    monkeypatch, capsys
):
    switches = make_multi_switch_config()["switches"]
    checked = []

    def credentials(switch, config_file):
        if switch["name"] == "SWITCH-A":
            raise EOFError("synthetic input failure")
        return "user-b", "password-b"

    monkeypatch.setattr(checker, "get_switch_credentials", credentials)
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda switch, *args: checked.append(switch["name"]) or "ok",
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args, **kwargs: pytest.fail("A healthy switch must not be renewed"),
    )

    result = checker.renew_due_certificates(
        switches,
        Path("config.toml"),
        30,
        make_csr_settings(),
        make_opnsense_settings(),
        synthetic_ca_snapshot(),
    )

    assert result == checker.EXIT_ERROR
    assert checked == ["SWITCH-B"]
    captured = capsys.readouterr()
    assert "Unexpected credential resolution failure" in captured.out
    assert "Action:           No renewal attempted" in captured.out
    assert "synthetic input failure" not in captured.out + captured.err
    assert "Renewal summary" in captured.out
    assert "Healthy:             1" in captured.out
    assert "Errors:              1" in captured.out


def test_renew_due_credential_keyboard_interrupt_propagates(monkeypatch):
    switches = make_multi_switch_config()["switches"]
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: (_ for _ in ()).throw(KeyboardInterrupt()),
    )
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda *args: pytest.fail("No check should follow interrupted credentials"),
    )

    with pytest.raises(KeyboardInterrupt):
        checker.renew_due_certificates(
            switches,
            Path("config.toml"),
            30,
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )


@pytest.mark.parametrize(
    ("exception", "message"),
    [
        (checker.RenewalPreflightError("pending CSR"), "no renewal change"),
        (
            checker.CSRGenerationPreAttemptError("invalid settings"),
            "before CSR creation was attempted",
        ),
        (
            checker.CSRGenerationError("pending CSR may remain"),
            "pending CSR may remain",
        ),
        (checker.CSRSigningError("signing failed"), "CSR signing failed"),
        (
            checker.CertificatePreInstallationError("validation failed"),
            "installation did not begin",
        ),
        (
            checker.CertificateInstallationAttemptError("channel failed"),
            "inspect the switch manually",
        ),
        (
            checker.LiveHTTPSVerificationError("timed out"),
            "may already be active",
        ),
    ],
)
def test_renew_due_failure_class_continues_without_retry(
    monkeypatch, capsys, exception, message
):
    switches = make_multi_switch_config()["switches"]
    renewal_calls = []

    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda switch, config_file: ("user", "pass")
    )
    monkeypatch.setattr(checker, "check_switch", lambda *args: "renewal_due")

    def renew(switch, *args, **kwargs):
        renewal_calls.append(switch["name"])
        if switch["name"] == "SWITCH-A":
            raise exception

    monkeypatch.setattr(checker, "renew_certificate", renew)

    result = checker.renew_due_certificates(
        switches,
        Path("config.toml"),
        30,
        make_csr_settings(),
        make_opnsense_settings(),
        synthetic_ca_snapshot(),
    )

    assert result == checker.EXIT_ERROR
    assert renewal_calls == ["SWITCH-A", "SWITCH-B"]
    captured = capsys.readouterr()
    assert message in captured.err
    assert "Renewed:             1" in captured.out
    assert "Errors:              1" in captured.out


def test_renew_due_unexpected_renewal_failure_is_sanitized_and_isolated(
    monkeypatch, capsys
):
    switches = make_multi_switch_config()["switches"]
    renewal_calls = []

    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda switch, config_file: ("user", "pass")
    )
    monkeypatch.setattr(checker, "check_switch", lambda *args: "renewal_due")

    def renew(switch, *args, **kwargs):
        renewal_calls.append(switch["name"])
        if switch["name"] == "SWITCH-A":
            raise RuntimeError("synthetic unexpected failure")

    monkeypatch.setattr(checker, "renew_certificate", renew)

    result = checker.renew_due_certificates(
        switches,
        Path("config.toml"),
        30,
        make_csr_settings(),
        make_opnsense_settings(),
        synthetic_ca_snapshot(),
    )

    assert result == checker.EXIT_ERROR
    assert renewal_calls == ["SWITCH-A", "SWITCH-B"]
    captured = capsys.readouterr()
    combined_output = captured.out + captured.err
    assert "Unexpected renewal failure (RuntimeError)" in captured.err
    assert "Renewal state may be uncertain" in captured.err
    assert "No automatic retry, cleanup, or rollback was attempted" in captured.err
    assert "synthetic unexpected failure" not in combined_output
    assert "no pending CSR was created" not in combined_output
    assert "no renewal change was attempted" not in combined_output
    assert "installation did not begin" not in combined_output
    assert "Renewal summary" in captured.out
    assert "Renewed:             1" in captured.out
    assert "Errors:              1" in captured.out


def test_renew_due_renewal_keyboard_interrupt_propagates(monkeypatch):
    switches = make_multi_switch_config()["switches"]
    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda switch, config_file: ("user", "pass")
    )
    monkeypatch.setattr(checker, "check_switch", lambda *args: "renewal_due")
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args, **kwargs: (_ for _ in ()).throw(KeyboardInterrupt()),
    )

    with pytest.raises(KeyboardInterrupt):
        checker.renew_due_certificates(
            switches,
            Path("config.toml"),
            30,
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )


def test_renew_due_monitor_exception_does_not_stop_later_switch(monkeypatch):
    switches = make_multi_switch_config()["switches"]
    renewed = []

    monkeypatch.setattr(
        checker, "get_switch_credentials", lambda switch, config_file: ("user", "pass")
    )

    def check(switch, *args):
        if switch["name"] == "SWITCH-A":
            raise OSError("SSH channel failed")
        return "renewal_due"

    monkeypatch.setattr(checker, "check_switch", check)
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda switch, *args, **kwargs: renewed.append(switch["name"]),
    )

    assert (
        checker.renew_due_certificates(
            switches,
            Path("config.toml"),
            30,
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )
        == checker.EXIT_ERROR
    )
    assert renewed == ["SWITCH-B"]


@pytest.mark.parametrize(
    ("missing_section", "message"),
    [
        ("csr", r"\[csr\]"),
        ("opnsense", r"\[opnsense\]"),
        ("verification", r"\[verification\]"),
    ],
)
def test_renew_due_validates_renewal_config_before_credentials(
    monkeypatch, capsys, missing_section, message
):
    config = make_multi_switch_config()
    del config[missing_section]
    monkeypatch.setattr(checker.sys, "argv", ["aruba_cert_renewer.py", "--renew-due"])
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )

    assert checker.main() == checker.EXIT_ERROR
    assert re.search(message, capsys.readouterr().err)


def test_renew_due_selected_switch_fails_before_credentials(monkeypatch):
    monkeypatch.setattr(
        checker.sys,
        "argv",
        ["aruba_cert_renewer.py", "--renew-due", "--switch", "UNKNOWN"],
    )
    monkeypatch.setattr(
        checker, "load_config", lambda config_file: make_multi_switch_config()
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Credentials should not be requested"),
    )

    assert checker.main() == checker.EXIT_ERROR


@pytest.mark.parametrize(
    ("switch_args", "expected_switch"),
    [
        ([], ["SWITCH-A", "SWITCH-B"]),
        (["--switch", "SWITCH-B"], ["SWITCH-B"]),
    ],
)
def test_renew_due_main_healthy_run_uses_selection_without_opnsense_contact(
    monkeypatch, capsys, switch_args, expected_switch
):
    for variable in (
        "OPNSENSE_API_KEY",
        "OPNSENSE_API_SECRET",
        "OPNSENSE_API_KEY_FILE",
        "OPNSENSE_API_SECRET_FILE",
    ):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setattr(
        checker.sys,
        "argv",
        ["aruba_cert_renewer.py", "--renew-due", *switch_args],
    )
    monkeypatch.setattr(
        checker, "load_config", lambda config_file: make_multi_switch_config()
    )
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    checked = []
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda switch, *args: checked.append(switch["name"]) or "ok",
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args, **kwargs: pytest.fail("Healthy certificates must not be renewed"),
    )
    monkeypatch.setattr(
        checker,
        "OPNsenseClient",
        lambda *args, **kwargs: pytest.fail("Healthy run must not contact OPNsense"),
    )

    assert checker.main() == checker.EXIT_OK
    assert checked == expected_switch
    assert f"Switches processed: {len(expected_switch)}" in capsys.readouterr().out


@pytest.mark.parametrize("warning_days", [0, 396])
def test_automatic_renewal_window_accepts_satisfiable_threshold(warning_days):
    checker.validate_automatic_renewal_window(warning_days, make_opnsense_settings())


@pytest.mark.parametrize("warning_days", [397, 398])
def test_renew_due_rejects_invalid_window_before_device_access(
    monkeypatch, capsys, warning_days
):
    config = make_multi_switch_config()
    config["settings"]["warning_days"] = warning_days
    monkeypatch.setattr(checker.sys, "argv", ["aruba_cert_renewer.py", "--renew-due"])
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("No credentials should be read"),
    )
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda *args: pytest.fail("No switch access should occur"),
    )
    monkeypatch.setattr(
        checker,
        "OPNsenseClient",
        lambda *args: pytest.fail("No signing should occur"),
    )

    assert checker.main() == checker.EXIT_ERROR
    assert "settings.warning_days" in capsys.readouterr().err


def test_forced_renew_does_not_reject_automatic_threshold(monkeypatch):
    config = make_multi_switch_config()
    config["settings"]["warning_days"] = 397
    calls = []
    monkeypatch.setattr(
        checker.sys,
        "argv",
        ["aruba_cert_renewer.py", "--switch", "SWITCH-A", "--renew"],
    )
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args, **kwargs: calls.append(kwargs),
    )

    assert checker.main() == checker.EXIT_OK
    assert calls == [{}]


@pytest.mark.parametrize("mode", ["--renew", "--renew-due"])
def test_busy_lifecycle_rejects_before_switch_or_opnsense(monkeypatch, capsys, mode):
    config = make_multi_switch_config()
    switch = config["switches"][0]
    argv = ["aruba_cert_renewer.py", mode, "--switch", switch["name"]]
    monkeypatch.setattr(checker.sys, "argv", argv)
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    monkeypatch.setattr(
        checker,
        "check_switch",
        lambda *args: pytest.fail("Busy call contacted switch"),
    )
    monkeypatch.setattr(
        checker,
        "renew_certificate",
        lambda *args: pytest.fail("Busy call started renewal"),
    )
    monkeypatch.setattr(
        checker,
        "OPNsenseClient",
        lambda *args: pytest.fail("Busy call contacted OPNsense"),
    )

    with lifecycle_lock.lifecycle_lock(switch["host"]):
        assert checker.main() == checker.EXIT_ERROR
    output = capsys.readouterr()
    assert "already in progress" in output.err + output.out
    if mode == "--renew-due":
        assert "No renewal attempted" in output.out


@pytest.mark.parametrize("status", ["ok", "renewal_due"])
def test_renew_due_holds_lock_through_check_and_renewal(monkeypatch, status):
    switch = make_multi_switch_config()["switches"][0]
    calls = []

    def assert_locked(stage):
        with (
            pytest.raises(lifecycle_lock.LifecycleLockBusy),
            lifecycle_lock.lifecycle_lock(switch["host"]),
        ):
            pytest.fail("Lifecycle lock was released too early")
        calls.append(stage)

    def check(*args):
        assert_locked("check")
        return status

    def renew(*args, **kwargs):
        assert kwargs == {"minimum_remaining_days": 30}
        assert_locked("renew")

    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    monkeypatch.setattr(checker, "check_switch", check)
    monkeypatch.setattr(checker, "renew_certificate", renew)

    assert (
        checker.renew_due_certificates(
            [switch],
            Path("config.toml"),
            30,
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )
        == checker.EXIT_OK
    )
    assert calls == (["check"] if status == "ok" else ["check", "renew"])
    with lifecycle_lock.lifecycle_lock(switch["host"]):
        pass


@pytest.mark.parametrize(
    ("remaining_seconds", "accepted"),
    [(30 * 86400 + 1, True), (30 * 86400, False), (30 * 86400 - 1, False)],
)
def test_issued_certificate_requires_strict_remaining_window(
    remaining_seconds, accepted
):
    now = datetime(2026, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(seconds=remaining_seconds)
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=not_after - timedelta(days=397), not_after=not_after
    )
    args = (certificate_pem, csr, make_config()["switches"][0], 397)

    if accepted:
        checker.validate_issued_certificate(
            *args, now=now, minimum_remaining_days=30, digest="sha256"
        )
    else:
        with pytest.raises(ValueError, match="remaining validity"):
            checker.validate_issued_certificate(
                *args,
                now=now,
                minimum_remaining_days=30,
                digest="sha256",
            )
        checker.validate_issued_certificate(*args, now=now, digest="sha256")


def test_automatic_short_lived_certificate_never_reaches_install(monkeypatch):
    switch = make_config()["switches"][0]
    now = datetime(2026, 1, 1, tzinfo=UTC)
    not_after = now + timedelta(days=30)
    _, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=not_after - timedelta(days=397), not_after=not_after
    )
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "current",
            "new_certificate_name": "new-certificate",
        },
    )
    monkeypatch.setattr(checker, "generate_csr", lambda *args: "synthetic CSR")

    def sign(*args, **kwargs):
        checker.validate_issued_certificate(
            certificate_pem,
            csr,
            switch,
            397,
            now=now,
            minimum_remaining_days=kwargs["minimum_remaining_days"],
            digest="sha256",
        )
        return certificate_pem

    monkeypatch.setattr(checker, "sign_pending_csr", sign)
    monkeypatch.setattr(
        checker,
        "install_pending_certificate",
        lambda *args, **kwargs: pytest.fail("Short-lived certificate reached install"),
    )

    with pytest.raises(checker.CSRSigningError, match="remaining validity"):
        checker.renew_certificate(
            switch,
            "user",
            "password",
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
            minimum_remaining_days=30,
        )


def test_automatic_minimum_reaches_signing_and_preinstallation(monkeypatch):
    switch = make_config()["switches"][0]
    stages = []
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "current",
            "new_certificate_name": "new-certificate",
        },
    )
    monkeypatch.setattr(checker, "generate_csr", lambda *args: "synthetic CSR")

    def sign(*args, **kwargs):
        stages.append(("sign", kwargs))
        return "synthetic certificate"

    def install(*args, **kwargs):
        stages.append(("install", kwargs))
        return object()

    monkeypatch.setattr(checker, "sign_pending_csr", sign)
    monkeypatch.setattr(checker, "install_pending_certificate", install)
    monkeypatch.setattr(checker, "verify_live_https_certificate", lambda *args: None)

    checker.renew_certificate(
        switch,
        "user",
        "password",
        make_csr_settings(),
        make_opnsense_settings(),
        synthetic_ca_snapshot(),
        minimum_remaining_days=30,
    )
    assert stages == [
        ("sign", {"minimum_remaining_days": 30}),
        ("install", {"digest": "sha256", "minimum_remaining_days": 30}),
    ]


@pytest.mark.parametrize(
    ("mode", "options"),
    [
        ("--generate-csr", []),
        ("--sign-csr", ["--certificate-output", "issued.pem"]),
        ("--install-certificate", ["--certificate-input", "issued.pem"]),
    ],
)
def test_busy_staged_mutation_does_not_start(monkeypatch, mode, options):
    config = make_multi_switch_config()
    switch = config["switches"][0]
    monkeypatch.setattr(
        checker.sys,
        "argv",
        [
            "aruba_cert_renewer.py",
            mode,
            "--switch",
            switch["name"],
            "--certificate-name",
            "webcert-new",
            *options,
        ],
    )
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker, "read_certificate_input", lambda path: "synthetic certificate"
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda *args: pytest.fail("Busy command read credentials"),
    )
    monkeypatch.setattr(
        checker, "generate_csr", lambda *args: pytest.fail("Busy command generated CSR")
    )
    monkeypatch.setattr(
        checker,
        "sign_pending_csr",
        lambda *args: pytest.fail("Busy command signed CSR"),
    )
    monkeypatch.setattr(
        checker,
        "install_pending_certificate",
        lambda *args: pytest.fail("Busy command installed certificate"),
    )

    with lifecycle_lock.lifecycle_lock(switch["host"]):
        assert checker.main() == checker.EXIT_ERROR


def test_explicit_operation_oserror_is_not_reported_as_lock_failure(monkeypatch):
    config = make_multi_switch_config()
    switch = config["switches"][0]
    operation_error = OSError("synthetic post-CSR output failure")
    stages = []
    monkeypatch.setattr(
        checker.sys,
        "argv",
        ["aruba_cert_renewer.py", "--renew", "--switch", switch["name"]],
    )
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )

    def fail_after_change(*args):
        stages.append("CSR creation attempted")
        raise operation_error

    monkeypatch.setattr(checker, "run_explicit_operation", fail_after_change)

    with pytest.raises(OSError) as raised:
        checker.main()
    assert raised.value is operation_error
    assert stages == ["CSR creation attempted"]
    with lifecycle_lock.lifecycle_lock(switch["host"]):
        pass


def test_post_csr_oserror_keeps_pending_csr_recovery_classification(
    monkeypatch, capsys
):
    config = make_multi_switch_config()
    switch = config["switches"][0]
    stages = []
    monkeypatch.setattr(
        checker.sys,
        "argv",
        ["aruba_cert_renewer.py", "--renew", "--switch", switch["name"]],
    )
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    monkeypatch.setattr(
        checker,
        "renewal_preflight",
        lambda *args, **kwargs: {
            "active_certificate_name": "current",
            "new_certificate_name": "webcert-new",
        },
    )
    monkeypatch.setattr(
        checker, "generate_csr", lambda *args: stages.append("generated")
    )

    def sign(*args, **kwargs):
        assert stages == ["generated"]
        raise OSError("synthetic signing transport failure")

    monkeypatch.setattr(checker, "sign_pending_csr", sign)
    monkeypatch.setattr(
        checker,
        "install_pending_certificate",
        lambda *args, **kwargs: pytest.fail("Certificate must not be installed"),
    )

    assert checker.main() == checker.EXIT_ERROR
    output = capsys.readouterr().err
    assert stages == ["generated"]
    assert "CSR signing failed" in output
    assert "pending CSR remains" in output
    assert "Lifecycle lock" not in output


def test_busy_first_switch_does_not_block_second_switch(monkeypatch, capsys):
    switches = make_multi_switch_config()["switches"]
    checked = []
    renewed = []
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )

    def check(switch, *args):
        checked.append(switch["name"])
        return "renewal_due"

    def renew(switch, *args, **kwargs):
        renewed.append(switch["name"])
        with (
            pytest.raises(lifecycle_lock.LifecycleLockBusy),
            lifecycle_lock.lifecycle_lock(switch["host"]),
        ):
            pytest.fail("Second switch was not locked during renewal")

    monkeypatch.setattr(checker, "check_switch", check)
    monkeypatch.setattr(checker, "renew_certificate", renew)
    monkeypatch.setattr(
        checker,
        "OPNsenseClient",
        lambda *args: pytest.fail("Busy switch contacted OPNsense"),
    )

    with lifecycle_lock.lifecycle_lock(switches[0]["host"]):
        assert (
            checker.renew_due_certificates(
                switches,
                Path("config.toml"),
                30,
                make_csr_settings(),
                make_opnsense_settings(),
                synthetic_ca_snapshot(),
            )
            == checker.EXIT_ERROR
        )
        with lifecycle_lock.lifecycle_lock(switches[1]["host"]):
            pass

    assert checked == ["SWITCH-B"]
    assert renewed == ["SWITCH-B"]
    assert "already in progress" in capsys.readouterr().out
    with lifecycle_lock.lifecycle_lock(switches[0]["host"]):
        pass


def test_aging_before_installation_rejects_certificate_at_warning_boundary(monkeypatch):
    switch = make_config()["switches"][0]
    first_validation = datetime(2026, 1, 1, tzinfo=UTC)
    installation_validation = first_validation + timedelta(seconds=1)
    not_after = installation_validation + timedelta(days=30)
    csr_pem, csr, certificate_pem = make_test_identity_and_certificate(
        not_before=not_after - timedelta(days=397), not_after=not_after
    )
    checker.validate_issued_certificate(
        certificate_pem,
        csr,
        switch,
        397,
        now=first_validation,
        minimum_remaining_days=30,
        digest="sha256",
    )

    class InstallationClock(datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is UTC
            return installation_validation

    connection = FakeInstallConnection(csr_pem)
    monkeypatch.setattr(checker, "datetime", InstallationClock)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)

    with pytest.raises(ValueError, match="remaining validity"):
        checker.install_pending_certificate(
            switch,
            "user",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            minimum_remaining_days=30,
            digest="sha256",
        )
    assert not connection.entered_config_mode
    assert all(command.startswith("show ") for command in connection.commands)


def test_aging_during_trust_check_rejects_before_installation(monkeypatch):
    switch = make_config()["switches"][0]
    first_validation = datetime(2026, 1, 1, tzinfo=UTC)
    pre_install_validation = first_validation + timedelta(seconds=1)
    not_after = pre_install_validation + timedelta(days=30)
    csr_pem, _, certificate_pem = make_test_identity_and_certificate(
        not_before=not_after - timedelta(days=397), not_after=not_after
    )

    class AdvancingClock(datetime):
        calls = 0

        @classmethod
        def now(cls, tz=None):
            assert tz is UTC
            cls.calls += 1
            return first_validation if cls.calls == 1 else pre_install_validation

    connection = FakeInstallConnection(csr_pem)
    monkeypatch.setattr(checker, "datetime", AdvancingClock)
    monkeypatch.setattr(checker, "ConnectHandler", lambda **kwargs: connection)
    monkeypatch.setattr(checker, "verify_issued_certificate_trust", lambda *args: None)

    with pytest.raises(ValueError, match="remaining validity"):
        checker.install_pending_certificate(
            switch,
            "user",
            "password",
            "webcert2027",
            certificate_pem,
            make_csr_settings(),
            397,
            synthetic_ca_snapshot(),
            digest="sha256",
            minimum_remaining_days=30,
        )
    assert AdvancingClock.calls == 2
    assert not connection.entered_config_mode
    assert all(command.startswith("show ") for command in connection.commands)


def test_renew_due_release_failure_counts_one_error_and_continues(monkeypatch, capsys):
    switches = make_multi_switch_config()["switches"]
    checked = []
    renewed = []
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )

    def check(switch, *args):
        checked.append(switch["name"])
        return "renewal_due" if switch is switches[0] else "ok"

    with monkeypatch.context() as close_patch:

        def renew(switch, *args, **kwargs):
            renewed.append(switch["name"])
            fail_next_lock_close(close_patch)

        monkeypatch.setattr(checker, "check_switch", check)
        monkeypatch.setattr(checker, "renew_certificate", renew)
        result = checker.renew_due_certificates(
            switches,
            Path("config.toml"),
            30,
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )

    output = capsys.readouterr().out
    assert result == checker.EXIT_ERROR
    assert checked == ["SWITCH-A", "SWITCH-B"]
    assert renewed == ["SWITCH-A"]
    assert "Switches processed: 2" in output
    assert "Healthy:             1" in output
    assert "Renewed:             0" in output
    assert "Errors:              1" in output
    assert "Renewal may already have completed" in output
    assert "inspect the switch manually" in output
    assert "No automatic retry, cleanup, or rollback" in output
    assert "No renewal attempted" not in output
    for switch in switches:
        with lifecycle_lock.lifecycle_lock(switch["host"]):
            pass


def test_renew_due_healthy_check_release_failure_is_not_renewal(monkeypatch, capsys):
    switch = make_multi_switch_config()["switches"][0]
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    with monkeypatch.context() as close_patch:

        def check(*args):
            fail_next_lock_close(close_patch)
            return "ok"

        monkeypatch.setattr(checker, "check_switch", check)
        monkeypatch.setattr(
            checker,
            "renew_certificate",
            lambda *args, **kwargs: pytest.fail("Healthy switch was renewed"),
        )
        result = checker.renew_due_certificates(
            [switch],
            Path("config.toml"),
            30,
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )

    output = capsys.readouterr().out
    assert result == checker.EXIT_ERROR
    assert "Switches processed: 1" in output
    assert "Renewed:             0" in output
    assert "Errors:              1" in output
    assert "check completed; no renewal was required" in output
    assert "Inspect local lifecycle lock state before retry" in output
    assert "Renewal may already have completed" not in output


@pytest.mark.parametrize("failure_stage", ["check", "renewal"])
def test_renew_due_existing_error_and_release_failure_remain_distinct(
    monkeypatch, capsys, failure_stage
):
    switch = make_multi_switch_config()["switches"][0]
    monkeypatch.setattr(
        checker,
        "get_switch_credentials",
        lambda switch, config_file: ("user", "password"),
    )
    with monkeypatch.context() as close_patch:

        def check(*args):
            if failure_stage == "check":
                fail_next_lock_close(close_patch)
                raise OSError("synthetic switch check failure")
            return "renewal_due"

        def renew(*args, **kwargs):
            fail_next_lock_close(close_patch)
            raise checker.CSRSigningError("synthetic signing failure")

        monkeypatch.setattr(checker, "check_switch", check)
        monkeypatch.setattr(checker, "renew_certificate", renew)
        result = checker.renew_due_certificates(
            [switch],
            Path("config.toml"),
            30,
            make_csr_settings(),
            make_opnsense_settings(),
            synthetic_ca_snapshot(),
        )

    output = capsys.readouterr()
    combined = output.out + output.err
    assert result == checker.EXIT_ERROR
    assert "Switches processed: 1" in output.out
    assert "Renewed:             0" in output.out
    assert "Errors:              1" in output.out
    assert "had already reported an error" in output.out
    assert "lifecycle lock release also failed" in output.out
    assert "Renewal may already have completed" not in combined
    if failure_stage == "check":
        assert "synthetic switch check failure" in combined
    else:
        assert "CSR signing failed" in combined


@pytest.mark.parametrize(
    "mode", ["--renew", "--install-certificate", "--sign-csr", "--generate-csr"]
)
@pytest.mark.parametrize("body_result", [checker.EXIT_OK, checker.EXIT_ERROR])
def test_explicit_mutation_release_failure_is_post_operation(
    monkeypatch, capsys, tmp_path, mode, body_result
):
    config = make_multi_switch_config()
    switch = config["switches"][0]
    argv = ["aruba_cert_renewer.py", mode, "--switch", switch["name"]]
    if mode != "--renew":
        argv.extend(["--certificate-name", "webcert-new"])
    if mode == "--sign-csr":
        argv.extend(["--certificate-output", str(tmp_path / "issued.pem")])
    if mode == "--install-certificate":
        argv.extend(["--certificate-input", str(tmp_path / "issued.pem")])
    monkeypatch.setattr(checker.sys, "argv", argv)
    monkeypatch.setattr(checker, "load_config", lambda config_file: config)
    monkeypatch.setattr(
        checker,
        "get_verification_ca_file",
        lambda config, config_file: synthetic_ca_snapshot(),
    )
    monkeypatch.setattr(
        checker, "read_certificate_input", lambda path: "synthetic certificate"
    )

    with monkeypatch.context() as close_patch:

        def completed_operation(*args):
            fail_next_lock_close(close_patch)
            if body_result == checker.EXIT_ERROR:
                checker.print_terminal(
                    "Error: Synthetic operation failure", file=checker.sys.stderr
                )
            return body_result

        monkeypatch.setattr(checker, "run_explicit_operation", completed_operation)
        result = checker.main()

    output = capsys.readouterr().err
    assert result == checker.EXIT_ERROR
    if body_result == checker.EXIT_OK:
        assert "Command body completed before lifecycle lock release failed" in output
        assert "operation may already have changed device state" in output
        assert "Operation had already reported an error" not in output
        assert "inspect it before retry" in output
    else:
        assert "Synthetic operation failure" in output
        assert "Operation had already reported an error" in output
        assert "lifecycle lock release also failed" in output
        assert "completed before lifecycle lock release failed" not in output
        assert "Inspect local lifecycle lock state before retry" in output
        assert "device state may have changed" not in output.lower()
    assert "No automatic retry, cleanup, or rollback" in output
    assert "No renewal attempted" not in output
    with lifecycle_lock.lifecycle_lock(switch["host"]):
        pass
