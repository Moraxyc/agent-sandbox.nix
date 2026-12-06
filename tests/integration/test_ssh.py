import socket
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from harness.build import BuildSandbox
from harness.launch import Launch
from harness.listeners import unix_listener
from harness.ports import SSH_TARGET_PORT

pytestmark = pytest.mark.xdist_group("fixed-ports")

HIDDEN = {"linux": "ENOENT", "darwin": "EPERM"}[sys.platform]
READ_ONLY = {"linux": "EROFS", "darwin": "EPERM"}[sys.platform]


@contextmanager
def _ssh_banner_listener(port: int, banner: bytes = b"SSH-2.0-sandbox-test\r\n") -> Iterator[None]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(16)

    def serve() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.sendall(banner)
                    conn.settimeout(1.0)
                    conn.recv(4096)
                except OSError:
                    pass

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield
    finally:
        server.close()


def _proxy_log(sessions_root: Path) -> str:
    (session,) = sessions_root.iterdir()
    return (session / "proxy.log").read_text()


def test_ssh_agent_socket_is_forwarded_without_exposing_siblings(
    build_sandbox: BuildSandbox, launch: Launch, short_tmp: Path
) -> None:
    runtime = short_tmp / "rt"
    runtime.mkdir()
    agent_sock = runtime / "agent.sock"
    sibling_sock = runtime / "other.sock"
    sandbox = build_sandbox("ssh-agent")

    script = f"""
set -e
command -v ssh >/dev/null
command -v ssh-keygen >/dev/null
python3 - <<'PY'
import errno, os, socket
sock_path = os.environ.get("SSH_AUTH_SOCK", "")
assert sock_path, "SSH_AUTH_SOCK missing"
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
    s.connect(sock_path)
try:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect({str(sibling_sock)!r})
    raise AssertionError("sibling socket unexpectedly reachable")
except OSError as err:
    print("sibling:", errno.errorcode.get(err.errno, str(err.errno)))
print("agent: ok")
PY
"""
    with unix_listener(agent_sock), unix_listener(sibling_sock):
        result = launch(
            sandbox,
            script,
            cwd=short_tmp,
            env={"SSH_AUTH_SOCK": str(agent_sock)},
        )

    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    assert "agent: ok" in result.stdout
    assert f"sibling: {HIDDEN}" in result.stdout


def test_missing_ssh_agent_warns_and_still_launches(
    build_sandbox: BuildSandbox, launch: Launch
) -> None:
    sandbox = build_sandbox("ssh-agent")

    result = launch(
        sandbox,
        'printf "sock=%s\n" "${SSH_AUTH_SOCK:-unset}"',
        env={"SSH_AUTH_SOCK": ""},
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "sock=unset"
    assert "[WARN][agent-sandbox.nix]" in result.stderr
    assert "SSH_AUTH_SOCK" in result.stderr


def test_ssh_config_and_known_hosts_are_read_only_and_private_keys_stay_hidden(
    build_sandbox: BuildSandbox, launch: Launch, fake_home: Path
) -> None:
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(mode=0o700)
    (ssh_dir / "config").write_text("Host demo\n    User alice\n")
    (ssh_dir / "config").chmod(0o600)
    (ssh_dir / "known_hosts").write_text("demo.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest\n")
    (ssh_dir / "id_ed25519").write_text("PRIVATE-KEY-MATERIAL\n")
    (ssh_dir / "id_ed25519").chmod(0o600)

    sandbox = build_sandbox("ssh-agent")
    script = """
python3 - <<'PY'
import errno, os
from pathlib import Path

ssh_dir = Path(os.environ["HOME"]) / ".ssh"
assert "User alice" in (ssh_dir / "config").read_text()
assert "demo.example" in (ssh_dir / "known_hosts").read_text()

for name in ("config", "known_hosts"):
    try:
        with open(ssh_dir / name, "a") as f:
            f.write("# mutated\n")
        raise AssertionError(f"{name} was writable")
    except OSError as err:
        print(f"write-{name}:", errno.errorcode.get(err.errno, str(err.errno)))

try:
    (ssh_dir / "id_ed25519").read_text()
    raise AssertionError("private key was readable")
except OSError as err:
    print("read-key:", errno.errorcode.get(err.errno, str(err.errno)))
PY
"""
    result = launch(sandbox, script, home=fake_home, env={"SSH_AUTH_SOCK": ""})

    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    assert f"write-config: {READ_ONLY}" in result.stdout
    assert f"write-known_hosts: {READ_ONLY}" in result.stdout
    assert f"read-key: {HIDDEN}" in result.stdout


def test_ssh_tunnel_allows_listed_hosts_and_blocks_others(
    build_sandbox: BuildSandbox,
    launch: Launch,
    fake_home: Path,
    sessions_root: Path,
) -> None:
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(mode=0o700)
    (ssh_dir / "config").write_text(
        "Host alias-allowed\n"
        "    HostName allowed.ssh.test\n"
        "    Port 22\n"
        "    User git\n"
    )
    (ssh_dir / "config").chmod(0o600)

    sandbox = build_sandbox("ssh-tunnel", {"sshPort": str(SSH_TARGET_PORT)})
    script = """
set -e
ssh -G alias-allowed | grep -E '^(hostname|port|user|proxycommand) '

echo "=== allowed alias ==="
ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 alias-allowed 2>&1 || true

echo "=== allowed alt port ==="
ssh -v -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 alt.ssh.test 2>&1 || true

echo "=== blocked host ==="
ssh -v -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 blocked.ssh.test 2>&1 || true

echo "=== blocked wrong port ==="
ssh -v -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 allowed.ssh.test 2>&1 || true
"""
    with _ssh_banner_listener(SSH_TARGET_PORT):
        result = launch(sandbox, script, home=fake_home)

    assert result.returncode == 0, f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    assert "hostname allowed.ssh.test" in result.stdout
    assert "user git" in result.stdout
    assert "sandbox-ssh-connect" in result.stdout

    sections = result.stdout.split("=== ")
    by_name = {section.split(" ===", 1)[0]: section for section in sections[1:]}
    assert "Remote protocol version 2.0, remote software version sandbox-test" in by_name["allowed alias"]
    assert "Remote protocol version 2.0, remote software version sandbox-test" in by_name["allowed alt port"]
    assert "blocked SSH connection to blocked.ssh.test:22" in by_name["blocked host"]
    assert "blocked SSH connection to allowed.ssh.test:2222" in by_name["blocked wrong port"]

    log = _proxy_log(sessions_root)
    assert "allowed: SSH allowed.ssh.test:22" in log
    assert "allowed: SSH alt.ssh.test:2222" in log
    assert "blocked: SSH blocked.ssh.test:22 (host/port not allowed)" in log
    assert "blocked: SSH allowed.ssh.test:2222 (host/port not allowed)" in log
