import json
import subprocess
from typing import Callable

import pytest

from harness.nix_eval import nix_eval


def test_defaults_to_empty() -> None:
    result = nix_eval()
    assert result.returncode == 0, result.stderr
    spec = json.loads(result.stdout)
    assert spec["optional_rw_dirs"] == []
    assert spec["optional_rw_files"] == []
    assert spec["optional_ro_dirs"] == []
    assert spec["optional_ro_files"] == []


def test_accepts_string_lists() -> None:
    result = nix_eval(
        optional_rw_dirs=["$HOME/.cache/test"],
        optional_rw_files=["$HOME/.test-rw"],
        optional_ro_dirs=["/Volumes/Develop"],
        optional_ro_files=["$PI_WAYLAND_SOCKET"],
    )
    assert result.returncode == 0, result.stderr
    spec = json.loads(result.stdout)
    assert spec["optional_rw_dirs"] == ["$HOME/.cache/test"]
    assert spec["optional_rw_files"] == ["$HOME/.test-rw"]
    assert spec["optional_ro_dirs"] == ["/Volumes/Develop"]
    assert spec["optional_ro_files"] == ["$PI_WAYLAND_SOCKET"]


@pytest.mark.parametrize(
    ("evaluate", "arg_name"),
    [
        pytest.param(lambda: nix_eval(optional_rw_dirs=[123]), "optionalRwDirs", id="optionalRwDirs"),
        pytest.param(lambda: nix_eval(optional_rw_files=[123]), "optionalRwFiles", id="optionalRwFiles"),
        pytest.param(lambda: nix_eval(optional_ro_dirs=[123]), "optionalRoDirs", id="optionalRoDirs"),
        pytest.param(lambda: nix_eval(optional_ro_files=[123]), "optionalRoFiles", id="optionalRoFiles"),
    ],
)
def test_non_string_list_is_rejected(
    evaluate: Callable[[], subprocess.CompletedProcess[str]], arg_name: str
) -> None:
    result = evaluate()
    assert result.returncode != 0
    assert f"{arg_name} must be a list of path strings" in result.stderr
