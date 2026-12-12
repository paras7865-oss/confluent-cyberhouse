"""setup-rtce registers the right MCP server, run against a stand-in `claude` command."""

import base64
import stat
import sys

import pytest

from cyberhouse import setup_rtce

SETTINGS = {
    "LIGHTNING_MCP_ENDPOINT": "https://mcp.us-east-1.aws.confluent.cloud/mcp/v1/context-engine/organizations/o/environments/e/kafka-clusters/c",
    "LIGHTNING_API_KEY": "KEY",
    "LIGHTNING_API_SECRET": "SECRET",
}


def test_token_is_basic_auth_of_key_and_secret():
    assert base64.b64decode(setup_rtce.basic_token("KEY", "SECRET")) == b"KEY:SECRET"


def test_claude_commands_register_an_http_server_with_the_auth_header():
    remove, add = setup_rtce.claude_commands("https://x/mcp", "TOKEN")
    assert remove == ["mcp", "remove", "cyberhouse-rtce", "-s", "local"]
    assert add == [
        "mcp", "add", "--transport", "http", "cyberhouse-rtce", "https://x/mcp",
        "--header", "Authorization: Basic TOKEN",
    ]  # fmt: skip


@pytest.fixture
def fake_claude(tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("the stand-in command is a shell script")
    path = tmp_path / "claude"
    path.write_text('#!/bin/sh\necho "claude $*" >> "$CALLS"\n', encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("CALLS", str(tmp_path / "calls.log"))
    monkeypatch.setattr(setup_rtce.config, "load", lambda keys: SETTINGS)
    return tmp_path / "calls.log"


def test_setup_registers_even_when_the_check_fails(fake_claude, monkeypatch, capsys):
    def unreachable(url, token):
        raise OSError("no network")

    monkeypatch.setattr(setup_rtce, "queryable_topics", unreachable)
    monkeypatch.setattr(sys, "argv", ["setup-rtce"])
    setup_rtce.main()
    calls = fake_claude.read_text(encoding="utf-8")
    assert "claude mcp remove cyberhouse-rtce -s local" in calls
    assert f"claude mcp add --transport http cyberhouse-rtce {SETTINGS['LIGHTNING_MCP_ENDPOINT']}" in calls
    out = capsys.readouterr().out
    assert "Could not reach" in out and "fix that first" in out
    assert "SECRET" not in out


def test_check_lists_topics_and_registers_nothing(fake_claude, monkeypatch, capsys):
    monkeypatch.setattr(setup_rtce, "queryable_topics", lambda url, token: ["entity_profile", "security_actions"])
    monkeypatch.setattr(sys, "argv", ["setup-rtce", "--check"])
    with pytest.raises(SystemExit) as stop:
        setup_rtce.main()
    assert stop.value.code == 0
    assert "entity_profile, security_actions" in capsys.readouterr().out
    assert not fake_claude.exists()
