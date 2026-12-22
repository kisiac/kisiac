import os
import shlex
from types import SimpleNamespace

import pytest

from kisiac import commands, update
from kisiac.runtime_settings import GlobalSettings, SudoMode


@pytest.mark.parametrize("host", ["localhost", "remote"])
@pytest.mark.parametrize("sudo_mode", [SudoMode.prompt, SudoMode.no_prompt])
@pytest.mark.parametrize("user_hook", [False, True])
def test_hooks_preserve_shell_script(
    tmp_path, monkeypatch, host, sudo_mode, user_hook
) -> None:
    sudo = tmp_path / "sudo"
    sudo.write_text(
        "#!/bin/bash\n"
        'if [ "$1" = "-S" ]; then read -r password; exit 0; fi\n'
        'if [ "$1" = "-n" ]; then shift; fi\n'
        'if [ "$1" = "-u" ]; then export HOOK_TEST_USER="$2"; shift 2; fi\n'
        'exec "$@"\n'
    )
    sudo.chmod(0o755)
    ssh = tmp_path / "ssh"
    ssh.write_text('#!/bin/bash\nexec bash -c "$2"\n')
    ssh.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.delenv("HOOK_TEST_USER", raising=False)
    monkeypatch.setattr(commands, "_sudo_passwords", {})
    monkeypatch.setattr(commands, "provide_password", lambda *args, **kwargs: "test")
    monkeypatch.setattr(
        GlobalSettings, "get_instance", lambda: SimpleNamespace(sudo_mode=sudo_mode)
    )
    config = update.Config.__new__(update.Config)
    config._config = {"users": {"alice": {}}}
    monkeypatch.setattr(update.Config, "get_instance", lambda: config)

    output = shlex.quote(str(tmp_path / "output"))
    hook = (
        'if true; then { printf "%s\\n" "hello world"; '
        f"""printf '%s\\n' '$HOME; "literal"' "${{HOOK_TEST_USER:-system}}"; """
        f"}} > {output}; fi"
    )
    update.run_update_hooks(
        host,
        system_hooks=[] if user_hook else [hook],
        user_hooks=[hook] if user_hook else None,
    )

    assert (tmp_path / "output").read_text() == (
        'hello world\n$HOME; "literal"\n' + ("alice\n" if user_hook else "system\n")
    )


def test_hooks_render_variables_and_redact_logs(tmp_path, monkeypatch, capsys) -> None:
    sudo = tmp_path / "sudo"
    sudo.write_text('#!/bin/bash\nif [ "$1" = "-u" ]; then shift 2; fi\nexec "$@"\n')
    sudo.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(
        GlobalSettings,
        "get_instance",
        lambda: SimpleNamespace(sudo_mode=SudoMode.no_prompt),
    )
    config = update.Config.__new__(update.Config)
    config._config = {
        "vars": {
            "global_value": "global-secret",
            "shared_value": "system-secret",
            "number_value": 918273,
            "empty_value": "",
        },
        "users": {
            "alice": {
                "vars": {
                    "shared_value": "alice-secret",
                    "user_value": "alice-private",
                }
            }
        },
    }
    monkeypatch.setattr(update.Config, "get_instance", lambda: config)

    system_output = tmp_path / "system"
    user_output = tmp_path / "user"
    system_hook = (
        "printf '%s\\n' '{{ global_value }}|{{ shared_value }}|{{ number_value }}' > "
        + shlex.quote(str(system_output))
    )
    user_hook = (
        "printf '%s\\n' '{{ global_value }}|{{ shared_value }}|{{ user_value }}' > "
        + shlex.quote(str(user_output))
    )
    update.run_update_hooks("localhost", [system_hook], [user_hook])

    assert system_output.read_text() == "global-secret|system-secret|918273\n"
    assert user_output.read_text() == "global-secret|alice-secret|alice-private\n"
    logs = capsys.readouterr().err
    assert logs.count("Running command") == 2
    for secret in (
        "global-secret",
        "system-secret",
        "918273",
        "alice-secret",
        "alice-private",
    ):
        assert secret not in logs
