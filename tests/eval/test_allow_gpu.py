import json

from harness.nix_eval import nix_eval


def test_defaults_to_false() -> None:
    result = nix_eval()
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["allow_gpu"] is False


def test_true_is_accepted() -> None:
    result = nix_eval(allow_gpu=True)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["allow_gpu"] is True


def test_non_boolean_is_rejected() -> None:
    result = nix_eval(allow_gpu="yes")
    assert result.returncode != 0
    assert "allowGpu must be a boolean" in result.stderr
