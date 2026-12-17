import json
import os
import re
import select
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Mapping

from launcher.lib.build_spec import (
    ProxySpec,
    SandboxBuildSpec,
    SandboxBuildSpecDarwin,
    SandboxBuildSpecLinux,
)
from launcher.lib.constants import (
    CA_CERT,
    DECLARED_ENV_DIR,
    ERROR_PREFIX,
    FIREFOX_POLICIES,
    JAVA_TRUSTSTORE,
    NSS_DB,
    PROXY_LISTEN_HOST,
    PROXY_LOG,
    PROXY_STARTUP_TIMEOUT_SECONDS,
    SANDBOX_CA_CERT,
    SESSION_RETENTION,
    LAUNCH_PID,
)
from launcher.lib.credentials import build_proxy_credentials

# Deliberately undocumented; used by the test suite. XDG_STATE_HOME is the
# supported knob.
SESSIONS_ROOT_OVERRIDE = "AGENT_SANDBOX_SESSIONS_ROOT"
SESSIONS_ROOT_NAME = "agent-sandbox"
DEFAULT_STATE_HOME = ".local/state"
SESSION_DIR_TIMESTAMP = "%Y%m%d-%H%M%S"
# Must stay in step with the name create_session_dir builds: it is what stops
# the prune from touching anything else in a shared root.
SESSION_DIR_NAME = re.compile(r"\d{8}-\d{6}-\d+-.+")
# Inside the session directory, and 0700: under a shared temp root one
# session could write into a concurrent session's HOME, which the seatbelt
# profile grants process-exec on.
SANDBOX_HOME_NAME = "home"
SANDBOX_TMPDIR_NAME = "tmp"


@dataclass(frozen=True, kw_only=True)
class ProxyState:
    port: int
    pid: int
    ssh_port: int | None = None


@dataclass(frozen=True, kw_only=True)
class SessionState:
    session_dir: Path
    proxy: ProxyState | None
    nss_db: Path | None
    firefox_policies: Path | None
    java_truststore: Path | None


@dataclass(frozen=True, kw_only=True)
class SessionStateDarwin(SessionState):
    sandbox_home: Path
    sandbox_tmpdir: Path
    ssh_control_dir: Path | None = None


def _get_sessions_root() -> Path:
    override = os.environ.get(SESSIONS_ROOT_OVERRIDE)
    if override:
        return Path(override)

    state_home = os.environ.get("XDG_STATE_HOME")
    if state_home:
        return Path(state_home) / SESSIONS_ROOT_NAME

    home = os.environ.get("HOME")
    if not home:
        raise SystemExit(f"{ERROR_PREFIX} HOME is not set")
    return Path(home) / DEFAULT_STATE_HOME / SESSIONS_ROOT_NAME


def _is_session_live(session_dir: Path) -> bool:
    # Both error directions fall towards live: a finished session surviving
    # until the next launch is harmless, deleting a running one is not.
    try:
        pid = int((session_dir / LAUNCH_PID).read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False
    # Zero and negative pids address process groups rather than a process.
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _prune_sessions_root(root: Path) -> None:
    """Keep the newest SESSION_RETENTION sessions, and every running one:
    a running session is still reading its own directory."""
    try:
        sessions = [
            entry
            for entry in root.iterdir()
            if SESSION_DIR_NAME.fullmatch(entry.name) and entry.is_dir()
        ]
    except OSError:
        return

    sessions.sort(key=lambda session: session.name, reverse=True)
    for session in sessions[SESSION_RETENTION:]:
        if _is_session_live(session):
            continue
        shutil.rmtree(session, ignore_errors=True)


def create_session_dir(spec: SandboxBuildSpec, now: datetime) -> Path:
    timestamp = now.strftime(SESSION_DIR_TIMESTAMP)
    name = f"{timestamp}-{os.getpid()}-{spec.out_name}"
    root = _get_sessions_root()
    _prune_sessions_root(root)
    session_dir = root / name
    try:
        session_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise SystemExit(
            f"{ERROR_PREFIX} could not create the session directory "
            f"{session_dir}: {error}"
        ) from error
    resolved = Path(os.path.realpath(session_dir))
    _create_sandbox_dir(resolved, DECLARED_ENV_DIR)
    return resolved


def _create_sandbox_dir(session_dir: Path, name: str) -> Path:
    directory = session_dir / name
    try:
        directory.mkdir(mode=0o700)
    except OSError as error:
        raise SystemExit(
            f"{ERROR_PREFIX} could not create {directory}: {error}"
        ) from error
    return Path(os.path.realpath(directory))


def create_darwin_sandbox_home(session_dir: Path) -> Path:
    return _create_sandbox_dir(session_dir, SANDBOX_HOME_NAME)


def create_darwin_sandbox_tmpdir(session_dir: Path) -> Path:
    return _create_sandbox_dir(session_dir, SANDBOX_TMPDIR_NAME)


def create_darwin_ssh_control_dir() -> Path:
    try:
        directory = Path(tempfile.mkdtemp(prefix="asb-ssh-", dir="/tmp"))
    except OSError as error:
        raise SystemExit(
            f"{ERROR_PREFIX} could not create the SSH ControlMaster directory: {error}"
        ) from error
    return Path(os.path.realpath(directory))


def remove_sandbox_dir(directory: Path) -> None:
    shutil.rmtree(directory, ignore_errors=True)


def _start_proxy(proxy: ProxySpec, session_dir: Path) -> subprocess.Popen[str]:
    pairs = [f"{host}={address}" for host, address in proxy.redirects.items()]
    environ = {"SANDBOX_PROXY_REDIRECT": ",".join(pairs)}

    log = (session_dir / PROXY_LOG).open("a", encoding="utf-8")
    argv = [
        str(proxy.binary),
        str(proxy.allowlist_file),
        str(session_dir / CA_CERT),
        PROXY_LISTEN_HOST,
    ]
    if proxy.ssh_allowlist_file is not None:
        argv.append(str(proxy.ssh_allowlist_file))
    return subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=log,
        text=True,
        env=environ,
    )


def _read_proxy_ports(
    process: subprocess.Popen[str],
    session_dir: Path,
    *,
    expect_ssh_port: bool,
) -> tuple[int, int | None]:
    if process.stdout is None:
        raise SystemExit(f"{ERROR_PREFIX} sandbox proxy stdout was not captured")

    log = session_dir / PROXY_LOG
    deadline = time.monotonic() + PROXY_STARTUP_TIMEOUT_SECONDS
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise SystemExit(
                f"{ERROR_PREFIX} sandbox proxy did not report a port within "
                f"{PROXY_STARTUP_TIMEOUT_SECONDS:g}s (see {log})"
            )
        readable, _, _ = select.select([process.stdout], [], [], remaining)
        if readable:
            break
        if process.poll() is not None:
            raise SystemExit(
                f"{ERROR_PREFIX} sandbox proxy exited with status "
                f"{process.returncode} before reporting a port (see {log})"
            )

    # A dead child makes its pipe readable at EOF, so select above cannot
    # tell that case from a port arriving. An empty line is that EOF.
    reported = process.stdout.readline().strip()
    if not reported:
        if process.poll() is None:
            raise SystemExit(
                f"{ERROR_PREFIX} sandbox proxy closed its output without reporting "
                f"a port (see {log})"
            )
        raise SystemExit(
            f"{ERROR_PREFIX} sandbox proxy exited with status {process.returncode} "
            f"before reporting a port (see {log})"
        )
    if expect_ssh_port:
        match = re.fullmatch(r"([0-9]+)\s+([0-9]+)", reported)
        if not match:
            raise SystemExit(
                f"{ERROR_PREFIX} sandbox proxy reported {reported!r} instead of "
                f"HTTP and SSH ports (see {log})"
            )
        return int(match.group(1)), int(match.group(2))
    if not re.fullmatch(r"[0-9]+", reported):
        raise SystemExit(
            f"{ERROR_PREFIX} sandbox proxy reported {reported!r} instead of a port "
            f"(see {log})"
        )
    return int(reported), None


def kill_proxy(proxy: ProxyState | None) -> None:
    if proxy is None:
        return
    try:
        os.kill(proxy.pid, signal.SIGKILL)
    except OSError:
        pass


def create_proxy_state(
    spec: SandboxBuildSpec, session_dir: Path, secrets: Mapping[str, str]
) -> ProxyState | None:
    if spec.proxy is None:
        return None

    credentials = build_proxy_credentials(spec.injected_credentials, secrets)
    process = _start_proxy(spec.proxy, session_dir)
    try:
        if process.stdin is None:
            raise SystemExit(f"{ERROR_PREFIX} sandbox proxy stdin was not captured")
        try:
            process.stdin.write(json.dumps(credentials))
            process.stdin.close()
        except BrokenPipeError:
            pass
        port, ssh_port = _read_proxy_ports(
            process,
            session_dir,
            expect_ssh_port=spec.proxy.ssh_allowlist_file is not None,
        )
    except BaseException:
        if process.poll() is None:
            process.kill()
        raise
    return ProxyState(port=port, ssh_port=ssh_port, pid=process.pid)


def _populate_nss_db(
    certutil: Path, database_dir: Path, ca_cert: Path, reported_dir: Path
) -> None:
    database = f"sql:{database_dir}"
    for args in (
        ["-N", "--empty-password"],
        ["-A", "-t", "C,,", "-n", "sandbox-proxy", "-i", str(ca_cert)],
    ):
        result = subprocess.run(
            [str(certutil), "-d", database, *args],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            raise SystemExit(
                f"{ERROR_PREFIX} could not trust the sandbox proxy CA in {reported_dir}: "
                f"certutil {args[0]} exited with status {result.returncode}: "
                f"{result.stderr.strip()}"
            )


def _nss_db_staging_parents() -> tuple[Path, ...]:
    candidates: list[Path] = []
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR")
    if runtime_dir:
        candidates.append(Path(runtime_dir))
    candidates.append(Path("/dev/shm"))
    return tuple(path for path in candidates if path.is_dir())


def create_nss_db(spec: SandboxBuildSpecLinux, session_dir: Path) -> Path | None:
    certutil = spec.dependencies.certutil
    if (
        "chromium" not in spec.allow_headless_browsers
        or spec.proxy is None
        or certutil is None
    ):
        return None

    nss_db = _create_sandbox_dir(session_dir, NSS_DB)
    ca_cert = session_dir / CA_CERT

    # SQLite-backed NSS databases fdatasync heavily during initialisation and CA
    # import; on copy-on-write filesystems like Btrfs that blocks launch for
    # seconds. Stage on tmpfs when available and copy the finished files over.
    for parent in _nss_db_staging_parents():
        try:
            with tempfile.TemporaryDirectory(
                prefix="agent-sandbox-nssdb-", dir=parent
            ) as staging:
                staging_dir = Path(staging)
                _populate_nss_db(certutil, staging_dir, ca_cert, nss_db)
                for entry in staging_dir.iterdir():
                    if entry.is_file():
                        shutil.copy2(entry, nss_db / entry.name)
                return nss_db
        except OSError:
            continue

    _populate_nss_db(certutil, nss_db, ca_cert, nss_db)
    return nss_db


def create_java_truststore(
    spec: SandboxBuildSpecLinux | SandboxBuildSpecDarwin,
    session_dir: Path,
    destination_dir: Path,
) -> Path | None:
    openssl = spec.dependencies.openssl
    if not spec.java_proxy_integration or spec.proxy is None or openssl is None:
        return None

    truststore = destination_dir / JAVA_TRUSTSTORE
    result = subprocess.run(
        [
            str(openssl),
            "pkcs12",
            "-export",
            "-nokeys",
            "-in",
            str(spec.cacert_no_trust_rules_bundle),
            "-certfile",
            str(session_dir / CA_CERT),
            "-jdktrust",
            "anyExtendedKeyUsage",
            "-passout",
            "pass:changeit",
            "-out",
            str(truststore),
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"{ERROR_PREFIX} could not build the Java trust store {truststore}: "
            f"openssl pkcs12 exited with status {result.returncode}: "
            f"{result.stderr.strip()}"
        )
    return truststore


def create_firefox_policies(
    spec: SandboxBuildSpecLinux, session_dir: Path
) -> Path | None:
    if "firefox" not in spec.allow_headless_browsers or spec.proxy is None:
        return None

    policies = session_dir / FIREFOX_POLICIES
    document = {"policies": {"Certificates": {"Install": [SANDBOX_CA_CERT]}}}
    try:
        policies.write_text(json.dumps(document), encoding="utf-8")
    except OSError as error:
        raise SystemExit(
            f"{ERROR_PREFIX} could not write {policies}: {error}"
        ) from error
    return policies
