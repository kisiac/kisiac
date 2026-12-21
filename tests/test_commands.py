import os
import subprocess
from types import SimpleNamespace

import pytest

from kisiac import commands
from kisiac.common import HostAgnosticPath, UserError
from kisiac.config import File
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


@pytest.mark.parametrize(
    ("host", "sudo", "sudo_mode"),
    [
        ("localhost", True, SudoMode.no_prompt),
        ("remote", False, SudoMode.no_prompt),
        ("remote", True, SudoMode.prompt),
        ("remote", True, SudoMode.no_prompt),
    ],
)
@pytest.mark.parametrize("existing", [False, True])
def test_file_content_is_not_logged(
    tmp_path, monkeypatch, capsys, host, sudo, sudo_mode, existing
):
    sudo_executable = tmp_path / "sudo"
    sudo_executable.write_text(
        "#!/bin/bash\n"
        'if [ "$1" = "-S" ]; then read -r password; exit 0; fi\n'
        'if [ "$1" = "-n" ]; then shift; fi\n'
        'exec "$@"\n'
    )
    sudo_executable.chmod(0o755)
    ssh = tmp_path / "ssh"
    ssh.write_text('#!/bin/bash\nexec bash -c "$2"\n')
    ssh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(
        GlobalSettings,
        "get_instance",
        lambda: SimpleNamespace(sudo_mode=sudo_mode),
    )
    monkeypatch.setattr(commands, "_sudo_passwords", {})
    monkeypatch.setattr(commands, "provide_password", lambda *args, **kwargs: "test")

    target = tmp_path / "managed file's config"
    old_content = "old-private-content\n"
    new_content = "new-private-content\n"
    if existing:
        target.write_text(old_content)

    File(target_path=target, content=new_content).write(
        overwrite_existing=True, host=host, sudo=sudo
    )

    assert target.read_text() == new_content
    captured = capsys.readouterr()
    logs = captured.out + captured.err
    assert "Running command" in logs
    assert str(target) in logs
    assert old_content.strip() not in logs
    assert new_content.strip() not in logs
