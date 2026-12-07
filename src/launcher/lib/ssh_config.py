"""OpenSSH client config staging, /nix/store Include expansion, and ControlPath rewriting."""

import glob
import os
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

from launcher.lib.constants import (
    SSH_HOST_CONFIG,
    SSH_INCLUDE_PREFIX,
    WARN_PREFIX,
)

_NIX_STORE = Path("/nix/store")
_GLOB_CHARS = frozenset("*?[")


def parse_ssh_directive(line: str) -> tuple[str, str, str] | None:
    """Return (leading_whitespace, keyword, raw_args) for a config line, or None."""
    stripped = line.rstrip("\r\n")
    indent_len = len(stripped) - len(stripped.lstrip(" \t"))
    indent = stripped[:indent_len]
    body = stripped[indent_len:]
    if not body or body.startswith("#"):
        return None

    idx = 0
    while idx < len(body) and body[idx] not in (" ", "\t", "="):
        idx += 1
    keyword = body[:idx]
    rest = body[idx:].lstrip(" \t")
    if rest.startswith("="):
        rest = rest[1:].lstrip(" \t")
    return indent, keyword, rest


def split_ssh_args(args: str) -> list[str]:
    """Split OpenSSH config arguments, preserving double-quoted tokens."""
    tokens: list[str] = []
    current: list[str] = []
    in_quotes = False
    has_token = False
    i = 0
    while i < len(args):
        ch = args[i]
        if in_quotes:
            if ch == "\\" and i + 1 < len(args) and args[i + 1] in ('"', "\\"):
                current.append(args[i + 1])
                i += 2
                continue
            if ch == '"':
                in_quotes = False
                i += 1
                continue
            current.append(ch)
        else:
            if ch in (" ", "\t"):
                if has_token:
                    tokens.append("".join(current))
                    current.clear()
                    has_token = False
                i += 1
                continue
            has_token = True
            if ch == '"':
                in_quotes = True
                i += 1
                continue
            current.append(ch)
        i += 1
    if has_token:
        tokens.append("".join(current))
    return tokens


def format_ssh_arg(value: str) -> str:
    """Quote an OpenSSH config token when it contains whitespace or delimiters."""
    if not value or any(ch in value for ch in (" ", "\t", '"', "=", "#")):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def _is_under_store(path: Path, store_root: Path) -> bool:
    return path == store_root or store_root in path.parents


def _expand_store_include_text(
    text: str,
    store_root: Path,
    files: dict[Path, str],
    visiting: set[Path],
    warnings: list[str],
) -> str:
    store_prefix = str(store_root).rstrip("/") + "/"
    out_lines: list[str] = []
    for raw_line in text.splitlines():
        parsed = parse_ssh_directive(raw_line)
        if parsed is None:
            out_lines.append(raw_line)
            continue
        indent, keyword, args_str = parsed
        if keyword.lower() != "include":
            out_lines.append(raw_line)
            continue

        tokens = split_ssh_args(args_str)
        if not any(token.startswith(store_prefix) for token in tokens):
            out_lines.append(raw_line)
            continue

        expanded_tokens: list[str] = []
        for token in tokens:
            if not token.startswith(store_prefix):
                expanded_tokens.append(token)
                continue

            if any(ch in token for ch in _GLOB_CHARS):
                candidates = sorted(glob.glob(token))
            else:
                candidates = [token]

            for candidate in candidates:
                resolved = Path(os.path.realpath(candidate))
                if not _is_under_store(resolved, store_root):
                    warnings.append(
                        f"{WARN_PREFIX} ignoring SSH Include target '{resolved}': "
                        f"symlink resolves outside {store_root}."
                    )
                    continue
                if not resolved.is_file():
                    continue
                if resolved not in files and resolved not in visiting:
                    visiting.add(resolved)
                    try:
                        included_text = resolved.read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError) as error:
                        warnings.append(
                            f"{WARN_PREFIX} could not read SSH Include '{resolved}': {error}"
                        )
                        visiting.discard(resolved)
                        continue
                    files[resolved] = _expand_store_include_text(
                        included_text, store_root, files, visiting, warnings
                    )
                    visiting.discard(resolved)
                expanded_tokens.append(str(resolved))

        if expanded_tokens:
            rendered = " ".join(format_ssh_arg(token) for token in expanded_tokens)
            out_lines.append(f"{indent}{keyword} {rendered}")
        else:
            out_lines.append(f"{indent}# (sandbox skipped empty Include)")

    if not out_lines:
        return ""
    return "\n".join(out_lines) + ("\n" if text.endswith("\n") else "")


def expand_store_includes(
    text: str, *, store_root: Path = _NIX_STORE
) -> tuple[str, tuple[tuple[Path, str], ...], tuple[str, ...]]:
    """Expand /nix/store Include targets in host ssh_config text recursively."""
    files: dict[Path, str] = {}
    warnings: list[str] = []
    expanded = _expand_store_include_text(text, store_root, files, set(), warnings)
    return expanded, tuple(files.items()), tuple(warnings)


def rewrite_ssh_config_text(
    text: str,
    include_map: Mapping[Path, str],
    control_path: str | None,
) -> str:
    """Rewrite staged /nix/store Includes and ControlPath directives for the sandbox."""
    if not text:
        return text
    out_lines: list[str] = []
    for raw_line in text.splitlines():
        parsed = parse_ssh_directive(raw_line)
        if parsed is None:
            out_lines.append(raw_line)
            continue
        indent, keyword, args_str = parsed
        lower = keyword.lower()
        if lower == "include" and include_map:
            tokens = split_ssh_args(args_str)
            replaced = [include_map.get(Path(token), token) for token in tokens]
            rendered = " ".join(format_ssh_arg(token) for token in replaced)
            out_lines.append(f"{indent}{keyword} {rendered}")
            continue
        if lower == "controlpath" and control_path is not None:
            tokens = split_ssh_args(args_str)
            if len(tokens) == 1 and tokens[0].lower() == "none":
                out_lines.append(raw_line)
            else:
                out_lines.append(f"{indent}{keyword} {format_ssh_arg(control_path)}")
            continue
        out_lines.append(raw_line)

    result = "\n".join(out_lines)
    if text.endswith("\n"):
        result += "\n"
    return result


def render_ssh_tunnel_config(
    ssh_connect_binary: Path,
    proxy_host: str,
    ssh_proxy_port: int,
    include_host_config: str | None,
    control_path: str | None = None,
) -> str:
    lines = [
        "# Generated by agent-sandbox.nix to route SSH through the sandbox proxy.",
    ]
    if include_host_config is not None:
        escaped = include_host_config.replace('"', '\\"')
        lines.append(f'Include "{escaped}"')
    lines += [
        "",
        "Host *",
        f"    ProxyCommand {shlex.quote(str(ssh_connect_binary))} {proxy_host}:{ssh_proxy_port} %h %p",
    ]
    if control_path is not None:
        lines.append(f"    ControlPath {format_ssh_arg(control_path)}")
    lines.append("")
    return "\n".join(lines)


def render_ssh_control_config(control_path: str) -> str:
    return "\n".join(
        [
            "# Generated by agent-sandbox.nix to keep ControlMaster sockets inside the sandbox.",
            "Host *",
            f"    ControlPath {format_ssh_arg(control_path)}",
            "",
        ]
    )


@dataclass(frozen=True, kw_only=True)
class StagedSshFiles:
    ssh_config: str | None
    staged_files: tuple[tuple[str, str], ...]
    include_mounts: tuple[tuple[str, str], ...]
    has_host_config_file: bool


def prepare_sandbox_ssh_files(
    *,
    allow_ssh: bool,
    config_declared: bool,
    has_host_ssh_config: bool,
    ssh_config_text: str | None,
    ssh_store_includes: tuple[tuple[Path, str], ...],
    control_path: str | None,
    include_mount_path: Callable[[int], str],
    tunnel: tuple[Path, str, int] | None,
    host_config_include_path: str,
) -> StagedSshFiles:
    """Build staged SSH config and include files for session_dir."""
    staged: list[tuple[str, str]] = []
    include_mounts: list[tuple[str, str]] = []
    include_map: dict[Path, str] = {}

    for idx, (store_path, _) in enumerate(ssh_store_includes):
        mount_path = include_mount_path(idx)
        include_map[store_path] = mount_path
        filename = f"{SSH_INCLUDE_PREFIX}{idx}"
        include_mounts.append((filename, mount_path))

    for idx, (_, raw_include) in enumerate(ssh_store_includes):
        filename = f"{SSH_INCLUDE_PREFIX}{idx}"
        staged.append(
            (filename, rewrite_ssh_config_text(raw_include, include_map, control_path))
        )

    rewritten_host = (
        rewrite_ssh_config_text(ssh_config_text, include_map, control_path)
        if ssh_config_text is not None
        else None
    )

    if tunnel is not None:
        ssh_connect_binary, proxy_host, ssh_proxy_port = tunnel
        include_target: str | None = None
        if rewritten_host is not None:
            staged.append((SSH_HOST_CONFIG, rewritten_host))
            include_target = host_config_include_path
        elif has_host_ssh_config:
            include_target = host_config_include_path
        ssh_config = render_ssh_tunnel_config(
            ssh_connect_binary,
            proxy_host,
            ssh_proxy_port,
            include_target,
            control_path=control_path,
        )
        return StagedSshFiles(
            ssh_config=ssh_config,
            staged_files=tuple(staged),
            include_mounts=tuple(include_mounts),
            has_host_config_file=rewritten_host is not None,
        )

    if not allow_ssh or config_declared:
        return StagedSshFiles(
            ssh_config=None,
            staged_files=(),
            include_mounts=(),
            has_host_config_file=False,
        )

    if rewritten_host is not None:
        if control_path is not None:
            prefix = rewritten_host if (not rewritten_host or rewritten_host.endswith("\n")) else rewritten_host + "\n"
            ssh_config = (
                prefix
                + ("\n" if prefix else "")
                + "Host *\n"
                + f"    ControlPath {format_ssh_arg(control_path)}\n"
            )
        else:
            ssh_config = rewritten_host
        return StagedSshFiles(
            ssh_config=ssh_config,
            staged_files=tuple(staged),
            include_mounts=tuple(include_mounts),
            has_host_config_file=False,
        )

    if not has_host_ssh_config and control_path is not None:
        return StagedSshFiles(
            ssh_config=render_ssh_control_config(control_path),
            staged_files=(),
            include_mounts=(),
            has_host_config_file=False,
        )

    return StagedSshFiles(
        ssh_config=None,
        staged_files=(),
        include_mounts=(),
        has_host_config_file=False,
    )
