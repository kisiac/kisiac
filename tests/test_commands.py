import os
import subprocess
from types import SimpleNamespace

import pytest

from kisiac import commands
from kisiac.common import HostAgnosticPath, UserError
from kisiac.runtime_settings import GlobalSettings, SudoMode


@pytest.mark.parametrize("host", ["localhost", "remote"])
@pytest.mark.parametrize("shell_script", [False, True])
def test_unprivileged_commands(tmp_path, monkeypatch, host, shell_script) -> None:
    ssh = tmp_path / "ssh"
    ssh.write_text('#!/bin/bash\nexec bash -c "$2"\n')
    ssh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")

    cmd = ['printf "%s" "hello world"'] if shell_script else ["printf", "%s", "hello"]
    result = commands.run_cmd(cmd, host=host, shell_script=shell_script)

    assert result.stdout == ("hello world" if shell_script else "hello")


def test_sudo_password_cache_and_input(monkeypatch) -> None:
    monkeypatch.setattr(commands, "_sudo_passwords", {})
    monkeypatch.setattr(
        GlobalSettings,
        "get_instance",
        lambda: SimpleNamespace(sudo_mode=SudoMode.prompt),
    )
    prompts = []
    inputs = []

    def provide_password(*args, **kwargs):
        prompts.append(args)
        return "test"

    def run(cmd, **kwargs):
        inputs.append(kwargs["input"])
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(commands, "provide_password", provide_password)
    monkeypatch.setattr(commands.sp, "run", run)

    commands.run_cmd(["true"], sudo=True, input="payload")
    commands.run_cmd(["true"], sudo=True)

    assert len(prompts) == 1
    assert inputs == ["test\npayload", "test\n"]


def test_sudo_authentication_failure_clears_password(monkeypatch) -> None:
    monkeypatch.setattr(commands, "_sudo_passwords", {"localhost": "test"})
    monkeypatch.setattr(
        GlobalSettings,
        "get_instance",
        lambda: SimpleNamespace(sudo_mode=SudoMode.prompt),
    )
    monkeypatch.setattr(
        commands.sp,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd, 125, stdout="", stderr="denied" + commands._sudo_auth_error
        ),
    )

    with pytest.raises(UserError, match="Sudo authentication failed on localhost"):
        commands.run_cmd(["true"], sudo=True, check=False)
    assert "localhost" not in commands._sudo_passwords


@pytest.mark.parametrize("check", [False, True])
def test_sudo_command_failure_respects_check(monkeypatch, check) -> None:
    monkeypatch.setattr(commands, "_sudo_passwords", {"localhost": "test"})
    monkeypatch.setattr(
        GlobalSettings,
        "get_instance",
        lambda: SimpleNamespace(sudo_mode=SudoMode.prompt),
    )
    monkeypatch.setattr(
        commands.sp,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd, 7, stdout="", stderr="command failed"
        ),
    )

    if check:
        with pytest.raises(UserError, match="command failed"):
            commands.run_cmd(["false"], sudo=True)
    else:
        result = commands.run_cmd(["false"], sudo=True, check=False)
        assert result.returncode == 7


def test_remote_path_uses_command_module(monkeypatch) -> None:
    calls = []

    def run_cmd(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr(commands, "run_cmd", run_cmd)
    HostAgnosticPath("/tmp/example", host="remote", sudo=True).write_text("content")

    assert calls == [
        (
            ["tee", "/tmp/example"],
            {
                "input": "content",
                "host": "remote",
                "sudo": True,
                "user_error": True,
            },
        )
    ]
