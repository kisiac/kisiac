import shlex
import subprocess as sp
from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from kisiac.common import Redactor, UserError, log_msg, provide_password

_sudo_passwords: dict[str, str] = {}
_sudo_auth_error = "\nkisiac: sudo authentication failed\n"


def cmd_to_str(*cmds: Sequence[str | Path]) -> str:
    return "\n".join(" ".join(cmd) for cmd in cmds)


class _CommandFormatter(ABC):
    @abstractmethod
    def shell_command(self, user: str | None) -> str:
        pass

    @abstractmethod
    def direct_command(self) -> Sequence[str]:
        pass

    @abstractmethod
    def remote_command(
        self, host: str, cmd: Sequence[str], sudo: bool, prompt_for_sudo: bool
    ) -> Sequence[str]:
        pass

    def format(
        self, host: str, sudo: bool, prompt_for_sudo: bool, user: str | None
    ) -> Sequence[str]:
        if prompt_for_sudo:
            cmd = [
                "bash",
                "-c",
                (
                    'IFS= read -r password; printf "%s\\n" "$password" | '
                    'sudo -S -p "" -v || '
                    r'{ printf "\nkisiac: sudo authentication failed\n" >&2; exit 125; }; '
                    "unset password; "
                    'sudo -n bash -c "$1"; exit $?'
                ),
                "--",
                self.shell_command(user),
            ]
        elif sudo:
            cmd = ["sudo", "bash", "-c", self.shell_command(user)]
        else:
            cmd = self.direct_command()

        if host == "localhost":
            return cmd
        return self.remote_command(host, cmd, sudo, prompt_for_sudo)


class _ArgumentCommandFormatter(_CommandFormatter):
    def __init__(self, cmd: Sequence[str | Path]) -> None:
        def fmt_cmd_item(item: str | Path) -> str:
            str_item = str(item)
            if " " in str_item or "\t" in str_item:
                if '"' in str_item:
                    raise UserError(
                        f'command item {str_item} contains "-characters. This is currently not supported.'
                    )
                str_item = f'"{str_item}"'
            return str_item

        self.cmd = list(map(fmt_cmd_item, cmd))

    def shell_command(self, user: str | None) -> str:
        return " ".join(self.cmd)

    def direct_command(self) -> Sequence[str]:
        return self.cmd

    def remote_command(
        self, host: str, cmd: Sequence[str], sudo: bool, prompt_for_sudo: bool
    ) -> Sequence[str]:
        if prompt_for_sudo:
            return ["ssh", host, shlex.join(cmd)]
        if sudo:
            return ["ssh", host, f"sudo bash -c '{' '.join(cmd)}'"]
        return ["ssh", host, " ".join(cmd)]


class _ShellScriptFormatter(_CommandFormatter):
    def __init__(self, cmd: Sequence[str | Path]) -> None:
        if len(cmd) != 1:
            raise ValueError("A shell script must be passed as a single command item.")
        self.script = str(cmd[0])

    def shell_command(self, user: str | None) -> str:
        if user is not None:
            return shlex.join(["sudo", "-u", user, "bash", "-c", self.script])
        return self.script

    def direct_command(self) -> Sequence[str]:
        return ["bash", "-c", self.script]

    def remote_command(
        self, host: str, cmd: Sequence[str], sudo: bool, prompt_for_sudo: bool
    ) -> Sequence[str]:
        # The shared interface supplies sudo flags, but cmd is already wrapped.
        return ["ssh", host, shlex.join(cmd)]


def _sudo_input(host: str, input: str | None) -> str:
    if host not in _sudo_passwords:
        password = provide_password(f"Provide sudo password for {host}.", confirm=False)
        if "\n" in password or "\r" in password:
            raise UserError("Sudo passwords cannot contain newline characters.")
        _sudo_passwords[host] = password
    return f"{_sudo_passwords[host]}\n{input or ''}"


def run_cmd(
    cmd: Sequence[str | Path],
    input: str | None = None,
    host: str = "localhost",
    env: dict[str, Any] | None = None,
    sudo: bool = False,
    user: str | None = None,
    user_error: bool = True,
    user_error_msg: str = "",
    check: bool = True,
    shell_script: bool = False,
    redactor: Redactor | None = None
) -> sp.CompletedProcess[str]:
    """Run a command; shell_script treats its single item as a Bash script."""
    redactor = redactor or Redactor()

    if shell_script:
        formatter: _CommandFormatter = _ShellScriptFormatter(cmd)
    else:
        formatter = _ArgumentCommandFormatter(cmd)

    if user is not None and not shell_script:
        cmd = ["sudo", "-u", user, shlex.join(map(str, cmd))]
    sudo = sudo or user is not None

    prompt_for_sudo = False
    if sudo:
        from kisiac.runtime_settings import GlobalSettings, SudoMode

        prompt_for_sudo = GlobalSettings.get_instance().sudo_mode == SudoMode.prompt

    if prompt_for_sudo:
        input = _sudo_input(host, input)
    postprocesed_cmd = formatter.format(host, sudo, prompt_for_sudo, user)
    log_msg("Running command", cmd_to_str(cmd), host=host, redactor=redactor)
    try:
        result = sp.run(
            postprocesed_cmd,
            check=check and not prompt_for_sudo,
            text=True,
            capture_output=True,
            input=input,
            env=env,
        )
        if prompt_for_sudo:
            if result.returncode == 125 and result.stderr.endswith(_sudo_auth_error):
                del _sudo_passwords[host]
                detail = result.stderr.removesuffix(_sudo_auth_error).strip()
                raise UserError(
                    f"Sudo authentication failed on {host}"
                    f"{': ' + detail if detail else '.'}"
                )
            if check:
                result.check_returncode()
        return result
    except sp.CalledProcessError as e:
        if user_error:
            if user_error_msg:
                user_error_msg += ": "
            err = e.stderr
            if not err:
                err = e.stdout
            raise UserError(
                redactor.redact(f"{user_error_msg}Error occurred while running command: {err}")
            ) from e
        else:
            raise


def exists_cmd(cmd: str, host: str, sudo: bool) -> bool:
    try:
        run_cmd(["which", cmd], host=host, sudo=sudo, user_error=False)
        return True
    except sp.CalledProcessError:
        return False
