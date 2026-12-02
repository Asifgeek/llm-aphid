from typer.testing import CliRunner

from llmaphid import __version__
from llmaphid.cli import app, is_local_url

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_list_attacks_shows_seed_attack():
    result = runner.invoke(app, ["list-attacks"])
    assert result.exit_code == 0
    assert "di-001" in result.output


def test_is_local_url():
    assert is_local_url("http://localhost:8000/chat")
    assert is_local_url("http://127.0.0.1:8000")
    assert not is_local_url("https://example.com/chat")


def test_scan_non_local_target_needs_confirmation(tmp_path):
    cfg = tmp_path / "target.yaml"
    cfg.write_text("name: remote\nurl: https://example.com/chat\n", encoding="utf-8")
    result = runner.invoke(app, ["scan", str(cfg)], input="n\n")
    assert result.exit_code == 1
    assert "cancelled" in result.output
