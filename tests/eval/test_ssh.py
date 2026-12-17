import json
from typing import Literal

import pytest

from harness.nix_eval import nix_eval


def test_ssh_options_default_to_disabled() -> None:
    result = nix_eval()
    assert result.returncode == 0, result.stderr
    spec = json.loads(result.stdout)
    assert spec["allow_ssh"] is False
    assert spec["allow_ssh_agent"] is False
    assert spec["allowed_ssh_hosts"] == []
    assert "openssh" not in spec["sandbox_path"]


def test_allow_ssh_enables_openssh_on_path() -> None:
    result = nix_eval(allow_ssh=True)
    assert result.returncode == 0, result.stderr
    spec = json.loads(result.stdout)
    assert spec["allow_ssh"] is True
    assert "openssh" in spec["sandbox_path"]


def test_allow_ssh_rejects_non_boolean() -> None:
    result = nix_eval(allow_ssh="yes")
    assert result.returncode != 0
    assert "allowSsh must be a boolean" in result.stderr


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_allow_ssh_agent_requires_allow_unix_sockets(platform: Literal["linux", "darwin"]) -> None:
    result = nix_eval(platform=platform, allow_ssh_agent=True)
    assert result.returncode != 0
    assert "allowSshAgent = true requires allowUnixSockets = true" in result.stderr


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_allow_ssh_agent_with_unix_sockets_includes_openssh(platform: Literal["linux", "darwin"]) -> None:
    result = nix_eval(platform=platform, allow_ssh_agent=True, allow_unix_sockets=True)
    assert result.returncode == 0, result.stderr
    spec = json.loads(result.stdout)
    assert spec["allow_ssh_agent"] is True
    assert "openssh" in spec["sandbox_path"]


def test_allow_ssh_agent_rejects_non_boolean() -> None:
    result = nix_eval(allow_ssh_agent="yes", allow_unix_sockets=True)
    assert result.returncode != 0
    assert "allowSshAgent must be a boolean" in result.stderr


def test_allow_ssh_agent_rejects_env_ssh_auth_sock_clash() -> None:
    result = nix_eval(
        allow_ssh_agent=True,
        allow_unix_sockets=True,
        env={"SSH_AUTH_SOCK": "/tmp/custom.sock"},
    )
    assert result.returncode != 0
    assert "allowSshAgent = true must not be combined with env.SSH_AUTH_SOCK" in result.stderr


def test_allowed_ssh_hosts_requires_allowed_domains() -> None:
    result = nix_eval(allowed_ssh_hosts=["github.com"])
    assert result.returncode != 0
    assert "allowedSshHosts requires allowedDomains" in result.stderr


def test_allowed_ssh_hosts_normalizes_and_deduplicates() -> None:
    result = nix_eval(
        allowed_domains=[],
        allowed_ssh_hosts=[
            "GitHub.COM",
            "github.com:22",
            "ssh.github.com:443",
            "git.example.com:2222",
            "[2001:DB8::1]",
            "[2001:db8::1]:2222",
        ],
    )
    assert result.returncode == 0, result.stderr
    spec = json.loads(result.stdout)
    assert spec["allowed_ssh_hosts"] == [
        {"host": "github.com", "port": 22},
        {"host": "ssh.github.com", "port": 443},
        {"host": "git.example.com", "port": 2222},
        {"host": "2001:db8::1", "port": 22},
        {"host": "2001:db8::1", "port": 2222},
    ]
    assert spec["proxy"]["ssh_allowlist_file"] is not None
    assert spec["proxy"]["ssh_connect_binary"] is not None
    assert "openssh" in spec["sandbox_path"]


def test_empty_allowed_ssh_hosts_leaves_proxy_ssh_fields_null() -> None:
    result = nix_eval(allowed_domains=["example.com"])
    assert result.returncode == 0, result.stderr
    spec = json.loads(result.stdout)
    assert spec["proxy"]["ssh_allowlist_file"] is None
    assert spec["proxy"]["ssh_connect_binary"] is None


@pytest.mark.parametrize(
    "bad",
    [
        "github.com",
        [123],
        [""],
        ["github.com:0"],
        ["github.com:65536"],
        ["github.com:022"],
        ["github.com:abc"],
        ["*.github.com"],
        ["user@github.com"],
        ["github.com/path"],
        ["[not-ipv6]:22"],
        [".."],
        ["bücher.example"],
    ],
)
def test_allowed_ssh_hosts_rejects_invalid_entries(bad: object) -> None:
    result = nix_eval(allowed_domains=[], allowed_ssh_hosts=bad)
    assert result.returncode != 0
    assert "allowedSshHosts" in result.stderr
