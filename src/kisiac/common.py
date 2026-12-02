import os
import shlex
import subprocess as sp
import sys
from collections.abc import Callable, Iterable, Sequence
from enum import StrEnum
from pathlib import Path
from typing import Any, Self

import inquirer

cache = Path("~/.cache/kisiac").expanduser()
_sudo_passwords: dict[str, str] = {}
_sudo_auth_error = "\nkisiac: sudo authentication failed\n"


class UserSet(StrEnum):
    nobody = "nobody"
    owner = "owner"
    group = "group"
    others = "others"


def is_in_tmux_or_screen() -> bool:
    term = os.environ.get("TERM", "unknown")
    return term.startswith(("tmux", "screen"))


def as_list(method: Callable[..., Iterable]) -> Callable[..., list]:
    def wrapper(*args: Any, **kwargs: Any) -> list:
        return list(method(*args, **kwargs))

    return wrapper


def multiline_input(msg: str) -> str:
    lines = []
    print(msg, "Hit Ctrl+D to finish.")
    while True:
        try:
            lines.append(input())
        except EOFError:
            return "\n".join(lines)


def handle_key_error(msg: str) -> Callable:
    def decoator(func: Callable) -> Callable:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return func(*args, **kwargs)
            except KeyError as e:
                raise UserError(f"{msg}: {e}") from e

        return wrapper

    return decoator


class Singleton:
    @classmethod
    def get_instance(cls, *args, **kwargs) -> Self:
        if not hasattr(cls, "_instance") or cls._instance is None:
            cls._instance = cls(*args, **kwargs)
        return cls._instance


def confirm_action(desc: str) -> bool:
    from kisiac.runtime_settings import GlobalSettings

    if GlobalSettings.get_instance().non_interactive:
        return True

    log_msg(desc)
    response = inquirer.prompt(
        [
            inquirer.List(
                "action", message="Proceed?", choices=["yes", "no"], default="no"
            )
        ]
    )
    assert response is not None
    return response["action"] == "yes"


def provide_password(msg: str, envvar: str | None = None, confirm: bool = True) -> str:
    from kisiac.runtime_settings import GlobalSettings

    if envvar is not None:
        password = os.environ.get(envvar)

        if GlobalSettings.get_instance().non_interactive and password is None:
            raise UserError(
                f"No password provided via {envvar} but non-interactive mode activated."
            )

        if password is not None:
            return password

    while True:
        prompts = [inquirer.Password("password", message=msg)]
        if confirm:
            prompts.append(
                inquirer.Password("confirm_password", message="Confirm password")
            )
        response = inquirer.prompt(prompts)
        assert response is not None
        if confirm and response["password"] != response["confirm_password"]:
            log_msg("Passwords do not match, try again.")
        else:
            return response["password"]


def read_stdin_and_return_to_interactive() -> str:
    content = sys.stdin.read()

    # ensure that stdin is open again for the sudo prompt to work
    try:
        with open("/dev/tty") as tty:
            sys.stdin = tty
    except OSError:
        # No controlling terminal - keep original stdin
        # as there is no way to prompt the user anyway.
        pass

    return content


def exists_cmd(cmd: str, host: str, sudo: bool) -> bool:
    try:
        run_cmd(["which", cmd], host=host, sudo=sudo, user_error=False)
        return True
    except sp.CalledProcessError:
        return False


def log_msg(*msgs: Any, host: str | None = None) -> None:
    ann_msgs = list(msgs)
    if host is not None:
        ann_msgs = [f"[{host}]", *msgs]
    print(" ".join(map(str, ann_msgs)), file=sys.stderr)


def cmd_to_str(*cmds: Sequence[str | Path]) -> str:
    return "\n".join(" ".join(map(str, cmd)) for cmd in cmds)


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
) -> sp.CompletedProcess[str]:
    """Run a system command using subprocess.run and check for errors."""

    def fmt_cmd_item(item: str | Path) -> str:
        str_item = str(item)
        if " " in str_item or "\t" in str_item:
            if '"' in str_item:
                raise UserError(
                    f'command item {str_item} contains "-characters. This is currently not supported.'
                )
            str_item = f'"{str_item}"'
        return str_item

    postprocesed_cmd: Sequence[str] = list(map(fmt_cmd_item, cmd))
    prompt_for_sudo = False

    if user is not None:
        cmd = ["sudo", "-u", user, shlex.join(map(str, cmd))]
        sudo = True

    if sudo:
        from kisiac.runtime_settings import GlobalSettings, SudoMode

        prompt_for_sudo = GlobalSettings.get_instance().sudo_mode == SudoMode.prompt

    if prompt_for_sudo:
        if host not in _sudo_passwords:
            password = provide_password(
                f"Provide sudo password for {host}.", confirm=False
            )
            if "\n" in password or "\r" in password:
                raise UserError("Sudo passwords cannot contain newline characters.")
            _sudo_passwords[host] = password
        input = f"{_sudo_passwords[host]}\n{input or ''}"
        postprocesed_cmd = [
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
            " ".join(postprocesed_cmd),
        ]
        if host != "localhost":
            postprocesed_cmd = ["ssh", host, shlex.join(postprocesed_cmd)]
    elif sudo:
        postprocesed_cmd = ["sudo", "bash", "-c", f"{' '.join(postprocesed_cmd)}"]
    if host != "localhost" and not prompt_for_sudo:
        if sudo:
            postprocesed_cmd = [
                "ssh",
                host,
                f"sudo bash -c '{' '.join(postprocesed_cmd)}'",
            ]
        else:
            postprocesed_cmd = ["ssh", host, f"{' '.join(postprocesed_cmd)}"]
    log_msg("Running command", cmd_to_str(cmd), host=host)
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
                f"{user_error_msg}Error occurred while running command '{' '.join(postprocesed_cmd)}': {err}"
            ) from e
        else:
            raise


class UserError(Exception):
    """Base class for user-related errors."""


def check_type(item: str, value: Any, expected_type: Any) -> None:
    if not isinstance(value, expected_type):
        raise UserError(
            f"Expecting {expected_type} for {item}, found "
            f"value {value} of type {type(value)}."
        )


class HostAgnosticPath:
    def __init__(
        self, path: str | Path, host: str = "localhost", sudo: bool = False
    ) -> None:
        self.path = Path(path)
        self.host = host
        self.sudo = sudo
        if self.is_local_and_user():
            # if non local or sudo, shell commands will be used, which expand
            # the ~ operator automatically
            self.path = self.path.expanduser()

    def read_text(self) -> str:
        if self.is_local_and_user():
            return self.path.read_text()
        else:
            return self._run_cmd(["cat", str(self.path)]).stdout

    def write_text(self, content: str) -> None:
        if self.is_local_and_user():
            self.path.write_text(content)
        else:
            self._run_cmd(
                ["tee", str(self.path)],
                input=content,
            )

    def mkdir(self) -> None:
        if self.is_local_and_user():
            self.path.mkdir(parents=True, exist_ok=True)
        else:
            self._run_cmd(["mkdir", "-p", str(self.path)])

    def chmod(
        self, *mode: str, recursive: bool = True, only_dirs: bool = False
    ) -> None:
        self._chperm("chmod", ",".join(mode), recursive=recursive, only_dirs=only_dirs)

    def chown(self, user: str | None, group: str | None = None) -> None:
        if user is not None:
            owner = f"{user}:{group}" if group else user
            self._chperm("chown", owner)
        elif group is not None:
            self._chperm("chgrp", group)
        else:
            raise ValueError("Either user or group must be provided.")

    def setfacl(
        self, *mode: str, recursive: bool = True, default: bool = False
    ) -> None:
        self._chperm(
            "setfacl",
            *(["-d"] if default else []),
            "-m",
            ",".join(mode),
            recursive=recursive,
        )

    def setfacl_remove_defaults(self, recursive: bool = True) -> None:
        self._chperm(
            "setfacl",
            "-k",
            recursive=recursive,
        )

    def _chperm(
        self, cmd: str, *args: str, recursive: bool = True, only_dirs: bool = False
    ) -> None:
        if recursive and self.is_dir():
            if only_dirs:
                self._run_cmd(
                    [
                        "find",
                        str(self.path),
                        "-type",
                        "d",
                        "-exec",
                        cmd,
                        *args,
                        "{}",
                        "+",
                    ]
                )
                return
            else:
                args = ("-R", *args)
        self._run_cmd([cmd, *args, str(self.path)])

    def is_local_and_user(self) -> bool:
        return self.host == "localhost" and not self.sudo

    def _run_cmd(
        self, cmd: Sequence[str], input: str | None = None, user_error: bool = True
    ) -> sp.CompletedProcess[str]:
        return run_cmd(
            cmd,
            input=input,
            host=self.host,
            sudo=self.sudo,
            user_error=user_error,
        )

    def exists(self) -> bool:
        if self.is_local_and_user():
            return self.path.exists()
        else:
            try:
                self._run_cmd(
                    ["test", "-e", str(self.path)],
                    user_error=False,
                )
                return True
            except sp.CalledProcessError:
                return False

    def is_dir(self) -> bool:
        if self.is_local_and_user():
            return self.path.is_dir()
        else:
            try:
                self._run_cmd(
                    ["test", "-d", str(self.path)],
                    user_error=False,
                )
                return True
            except sp.CalledProcessError:
                return False

    def with_suffix(self, suffix: str) -> Self:
        return type(self)(self.path.with_suffix(suffix), host=self.host, sudo=self.sudo)

    @property
    def parents(self) -> Sequence[Self]:
        return [
            type(self)(parent, host=self.host, sudo=self.sudo)
            for parent in self.path.parents
        ]

    def __truediv__(self, other: Any) -> Self:
        return type(self)(self.path / other, host=self.host, sudo=self.sudo)

    def __rtruediv__(self, other: Any) -> Self:
        return type(self)(other / self.path, host=self.host, sudo=self.sudo)

    def __str__(self) -> str:
        if self.host == "localhost":
            return str(self.path)
        else:
            return f"{self.host}:{self.path}"
