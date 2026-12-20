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
    monkeypatch.setattr(
        update.Config,
        "get_instance",
        lambda: SimpleNamespace(users=[SimpleNamespace(username="alice")]),
    )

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
