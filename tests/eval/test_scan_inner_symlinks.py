import json

from harness.nix_eval import nix_eval


def test_defaults_to_true() -> None:
    result = nix_eval()
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["scan_inner_symlinks"] is True


def test_false_is_accepted() -> None:
    result = nix_eval(scan_inner_symlinks=False)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["scan_inner_symlinks"] is False


def test_non_boolean_is_rejected() -> None:
    result = nix_eval(scan_inner_symlinks="no")
    assert result.returncode != 0
    assert "scanInnerSymlinks must be a boolean" in result.stderr
