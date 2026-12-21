import base64
import platform
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Self

import git
import jinja2
import yaml
import yte
from deepmerge import always_merger
from pyfstab.entry import Entry as FstabEntry
from yte.exceptions import YteError

from kisiac.common import (
    HostAgnosticPath,
    Redactor,
    Singleton,
    UserError,
    UserSet,
    as_list,
    cache,
    check_type,
    handle_key_error,
    log_msg,
)
from kisiac.encryption import EncryptionSetup
from kisiac.lvm import LVMSetup
from kisiac.runtime_settings import GlobalSettings, SudoMode
from kisiac.zfs import ZFSSetup

config_file_path = Path("/etc/kisiac.yaml")


required_marker = object()


@dataclass
class Package:
    name: str
    cmd_spec: str | None
    desc: str
    with_pkgs: list[str]
    post_install: str | None
    channels: list[str]

    @property
    def cmd(self) -> str:
        return self.cmd_spec or self.name

    @property
    def install_cmd(self) -> str:
        supplement = " ".join(f"--with {pkg}" for pkg in self.with_pkgs)
        channels = " ".join(f"--channel {channel}" for channel in self.channels)

        if self.post_install:
            supplement += " && ".join([supplement, *self.post_install.splitlines()])

        return f"pixi global install {channels} {self.name} {supplement}"


class FileType(StrEnum):
    system = "system"
    user = "user"


@dataclass(frozen=True, order=True)
class Filesystem:
    device: Path | None
    label: str | None
    uuid: str | None
    fs_type: str
    mountpoint: Path | None
    options: str | None
    dump: int
    fsck: int

    def __post_init__(self) -> None:
        if (
            sum(1 for item in (self.device, self.label, self.uuid) if item is not None)
            != 1
        ):
            raise UserError("Filesystem may only have one of device, label or uuid.")

    @classmethod
    def from_fstab_entry(cls, entry: FstabEntry) -> Self:
        assert entry.device is not None
        assert entry.type is not None
        if entry.device.startswith("LABEL="):
            device = None
            label = entry.device[len("LABEL=") :]
            uuid = None
        elif entry.device.startswith("UUID="):
            device = None
            label = None
            uuid = entry.device[len("UUID=") :]
        else:
            device = Path(entry.device)
            label = None
            uuid = None
        return cls(
            device=device,
            label=label,
            uuid=uuid,
            fs_type=entry.type,
            mountpoint=Path(entry.dir) if entry.dir is not None else None,
            options=entry.options,
            dump=entry.dump or 0,
            fsck=entry.fsck or 0,
        )

    def to_fstab_entry(self) -> FstabEntry:
        return FstabEntry(
            _device=str(self.device or self.label or self.uuid),
            _dir=str(self.mountpoint) if self.mountpoint is not None else None,
            _type=self.fs_type,
            _options=self.options,
            _dump=self.dump,
            _fsck=self.fsck,
        )


@dataclass
class Permissions:
    owner: str | None
    group: str | None
    read: UserSet | None
    write: UserSet | None
    execute: UserSet | None
    setgid: bool
    setuid: bool
    sticky: bool


@dataclass
class File:
    target_path: Path
    content: str
    redactor: Redactor

    def write(self, overwrite_existing: bool, host: str, sudo: bool) -> Sequence[Path]:
        target_path = HostAgnosticPath(self.target_path, host=host, sudo=sudo)
        if target_path.exists():
            if target_path.read_text() == self.content:
                return []
            if not overwrite_existing:
                target_path = target_path.with_suffix(
                    f"{self.target_path.suffix}.updated"
                )
        created = []
        for ancestor in target_path.parents[::-1][1:]:
            if not ancestor.exists():
                ancestor.mkdir()
                created.append(ancestor.path)
        target_path.write_text(self.content)
        created.append(target_path.path)
        return created

    def chmod(self, host: str, *mode: str) -> None:
        target_path = HostAgnosticPath(self.target_path, host=host, sudo=True)
        target_path.chmod(*mode)


class Files:
    def __init__(self, config: "Config") -> None:
        cache_address = base64.b64encode(config.repo.encode()).decode()
        self.repo_cache = cache / cache_address
        log_msg(f"Config repo cache: {self.repo_cache}")
        self.infrastructure = config.infrastructure
        self.vars = config.vars
        self.user_vars = config.user_vars
        self._provided_status = {}

        if not self.repo_cache.exists():
            self.repo_cache.parent.mkdir(parents=True, exist_ok=True)
            self.repo = git.Repo.clone_from(config.repo, self.repo_cache)
        else:
            self.repo = git.Repo(self.repo_cache)
            if self.repo.remotes:
                # update to latest commit
                self.repo.remotes.origin.pull()
        # print latest commit ID of the repo
        log_msg(f"Config repo updated to commit {self.repo.head.commit.hexsha}")

    def _is_provided(self, path: Path) -> bool:
        provided_status = self._provided_status.get(path)
        if provided_status is not None:
            return provided_status
        provided_status = path.exists()
        log_msg(
            f"{path.relative_to(self.repo_cache)}: {'provided' if provided_status else 'not provided'}"
        )
        self._provided_status[path] = provided_status
        return provided_status

    def infrastructure_stack(self) -> Iterable[Path]:
        base = self.repo_cache / "infrastructure"
        all_path = base / "all"
        if self._is_provided(all_path):
            yield all_path
        if self.infrastructure is not None:
            infra_path = base / self.infrastructure
            if self._is_provided(infra_path):
                yield infra_path

    def host_stack(self) -> Iterable[Path]:
        hostname = platform.node()
        for infra in self.infrastructure_stack():
            base = infra / "hosts"
            if self._is_provided(base):
                for entry in base.iterdir():
                    if not entry.is_dir():
                        raise UserError(f"{base} may only contain directories")
                    # yield if all or entry matches hostname
                    regex = str(entry.name).replace("*", r".+")
                    if entry.name == "all" or re.match(regex, hostname):
                        yield entry

    def get_config(self) -> dict[str, Any]:
        config = {}
        for base in self.host_stack():
            config_path = base / "kisiac.yaml"
            if self._is_provided(config_path):
                with open(config_path, "r") as f:
                    always_merger.merge(config, load_config(f))
        return config

    def get_files(self, user: str | None) -> Iterable[File]:
        if user is not None:
            file_type = "user_files"
            vars = dict(self.vars) | self.user_vars(user)
            redactor = Redactor(vars.values())
            prefix = Path(f"~{user}")
            user_msg = f" for user {user}"
        else:
            file_type = "system_files"
            vars = self.vars
            redactor = Redactor(vars.values())
            prefix = Path("/")
            user_msg = ""

            # yield built-in system files
            templates = jinja2.Environment(
                loader=jinja2.PackageLoader("kisiac", "files"),
                autoescape=jinja2.select_autoescape(),
            )
            infrastructure = Config.get_instance().infrastructure
            infrastructure_name_len = len(infrastructure) if infrastructure else 0
            content = templates.get_template("kisiac.sh.j2").render(
                packages=Config.get_instance().user_software,
                infrastructure_name=infrastructure,
                infrastructure_name_len=infrastructure_name_len,
                messages=Config.get_instance().messages,
            )
            yield File(target_path=Path("/etc/profile.d/kisiac.sh"), content=content, redactor=redactor)

        for host in self.host_stack():
            collection = host / file_type
            templates = jinja2.Environment(
                loader=jinja2.FileSystemLoader(host),
                autoescape=jinja2.select_autoescape(),
            )
            for base, _, files in (collection).walk():
                for f in files:
                    filepath_msg = (base / f).relative_to(self.repo_cache)
                    log_msg("Processing file", filepath_msg)
                    if f.endswith(".j2"):
                        try:
                            content = templates.get_template(str(base / f)).render(
                                **vars
                            )
                        except jinja2.TemplateError as e:
                            raise UserError(
                                f"Error processing template {filepath_msg}{user_msg}: {e}"
                            )
                    elif f.endswith(".yaml"):
                        try:
                            with open(base / f, "r") as fileobj:
                                content = yte.process_yaml(
                                    fileobj, variables=vars, require_use_yte=True
                                )
                        except YteError as e:
                            raise UserError(
                                f"Error processing YAML {filepath_msg}{user_msg}: {e}"
                            )
                        assert content is not None
                        content = yaml.dump(content, indent=2)
                    else:
                        with open(base / f, "r") as content:
                            content = content.read()

                    yield File(prefix / (base / f).relative_to(collection), content, redactor=redactor)


@dataclass
class User:
    username: str
    primary_group: str
    secondary_groups: list[str]
    ssh_pub_key: str
    vars: dict[str, Any]
    managed: bool = True

    def fix_permissions(self, paths: Iterable[Path], host: str) -> None:
        for path in paths:
            path = HostAgnosticPath(path, host=host, sudo=True)
            # ensure that only user may read/write the paths
            if path.is_dir():
                path.chmod("u=rwx", "g-rwx", "o-rwx")
            else:
                path.chmod("u=rw", "g-rwx", "o-rwx")
            path.chown(self.username, self.primary_group)


class Config(Singleton):
    def __init__(self) -> None:
        # Config is bootstrapped via an env variable that contains YAML or the file config_file_path.
        # It at least has to contain the repo: ... key that points to a
        # git repo containing the actual config.
        # However, it may also contain e.g. user definitions or secret (environment)
        # variables.

        self._config: dict[str, Any] = {}

        config_set = False

        try:
            with open(config_file_path, "r") as f:
                self._config.update(load_config(f))
            config_set = True
        except (OSError, FileNotFoundError):
            # ignore missing file or read errors, we fall back to env var
            pass
        except Exception as e:
            # raise other errors
            raise UserError(f"Error reading config file {config_file_path}: {e}") from e

        if not config_set:
            raise UserError(
                "No config file found at "
                f"{config_file_path}. Run 'kisiac setup-config' to set up the "
                "configuration."
            )

        self._files: Files | None = None

        self._config.update(self.files.get_config())

        if (sudo_mode := self.sudo_mode) is not None:
            GlobalSettings.get_instance().sudo_mode = sudo_mode

    def as_str(self) -> str:
        return yaml.dump(self._config)

    def get(self, key: str, default: Any | None = required_marker) -> Any:
        value = self._config.get(key, default)

        if value is required_marker:
            raise UserError(f"Config lacks key {key}.")

        return value

    @property
    @handle_key_error("Invalid user configuration")
    def users(self) -> Iterable[User]:
        users = self.get("users")
        check_type("users key", users, dict)

        for username, settings in users.items():
            check_type(f"user {username}", settings, dict)
            groups = settings.get("groups", {})
            primary_group = groups.get("primary")
            secondary_groups = groups.get("secondary", [])
            check_type(f"user {username} groups", secondary_groups, list)
            managed = settings.get("managed", True)
            check_type(f"user {username} managed", managed, bool)
            yield User(
                username,
                ssh_pub_key=settings.get("ssh_pub_key"),
                vars=settings.get("vars", {}),
                primary_group=primary_group,
                secondary_groups=list(map(str, secondary_groups)),
                managed=managed,
            )

    @property
    def vars(self) -> dict[str, Any]:
        vars = self.get("vars", default={})
        check_type("vars key", vars, dict)
        return vars

    def user_vars(self, user: str) -> dict[str, Any]:
        vars = self.get("users", default={}).get(user, {}).get("vars", {})
        check_type(f"user {user} vars", vars, dict)
        return vars

    @property
    def infrastructure(self) -> str | None:
        infrastructure = self.get("infrastructure", default=None)
        check_type("infrastructure key", infrastructure, (str, type(None)))
        return infrastructure

    @property
    def require_terminal_multiplexer(self) -> bool:
        require = self.get("require_terminal_multiplexer", default=True)
        check_type("require_terminal_multiplexer key", require, bool)
        return require

    @property
    def sudo_mode(self) -> SudoMode | None:
        sudo_mode = self.get("sudo_mode", default=None)
        if sudo_mode is None:
            return None
        check_type("sudo_mode key", sudo_mode, str)
        try:
            sudo_mode = SudoMode(sudo_mode)
        except ValueError as e:
            raise UserError(f"Invalid sudo_mode value: {e}")
        return sudo_mode

    @property
    def repo(self) -> str:
        repo_url = self.get("repo")
        check_type("repo key", repo_url, str)
        return repo_url

    @property
    def files(self) -> Files:
        if self._files is None:
            self._files = Files(self)

        return self._files

    @property
    @as_list
    def user_software(self) -> Iterable[Package]:
        user_software = self.get("user_software")
        check_type("user_software key", user_software, list)
        for entry in user_software:
            check_type("user_software entry", entry, dict)
            with_pkgs = entry.get("with", [])
            check_type("user_software entry, key 'with'", with_pkgs, list)
            try:
                yield Package(
                    name=entry["pkg"],
                    cmd_spec=entry.get("cmd"),
                    desc=entry["desc"],
                    with_pkgs=with_pkgs,
                    post_install=entry.get("post_install"),
                    channels=entry.get("channels", []),
                )
            except KeyError as e:
                raise UserError(f"Missing {e} in user_software definition.")

    @property
    def system_software(self) -> list[str]:
        system_software = self.get("system_software", default=[])
        check_type("system_software key", system_software, list)
        return system_software

    @property
    def user_post_update_hooks(self) -> list[str]:
        hooks = self.get("user_post_update_hooks", default=[])
        check_type("user_post_update_hooks key", hooks, list)
        return hooks

    @property
    def system_pre_update_hooks(self) -> list[str]:
        hooks = self.get("system_pre_update_hooks", default=[])
        check_type("system_pre_update_hooks key", hooks, list)
        return hooks

    @property
    def system_post_update_hooks(self) -> list[str]:
        hooks = self.get("system_post_update_hooks", default=[])
        check_type("system_post_update_hooks key", hooks, list)
        return hooks

    @property
    def messages(self) -> Sequence[str]:
        messages = self.get("messages", default=[])
        check_type("message key", messages, list)
        return messages

    @property
    def encryption(self) -> EncryptionSetup:
        encryption = self.get("encryption", default=[])
        return EncryptionSetup.from_config(encryption)

    @property
    def lvm(self) -> LVMSetup | None:
        lvm = self.get("lvm", default=None)
        if lvm is None:
            return None
        return LVMSetup.from_config(lvm)

    @property
    def zfs(self) -> ZFSSetup:
        zfs = self.get("zfs", default=[])
        return ZFSSetup.from_config(zfs)

    @property
    def filesystems(self) -> set[Filesystem] | None:
        filesystems = self.get("filesystems", default=None)
        if filesystems is None:
            return None

        check_type("filesystems key", filesystems, list)

        entries = set()
        for settings in filesystems:
            check_type("filesystem item", settings, dict)
            device = settings.get("device")
            entries.add(
                Filesystem(
                    device=Path(device) if device is not None else None,
                    label=settings.get("label"),
                    uuid=settings.get("uuid"),
                    fs_type=settings["type"],
                    mountpoint=settings["mount"],
                    options=settings.get("options", ""),
                    dump=settings.get("dump", 0),
                    fsck=settings.get("pass", 2),
                )
            )
        if any(filesystem.fs_type == "swap" for filesystem in entries) and any(
            self.encryption
        ):
            raise UserError(
                "Swap partition set up, but physicial volume with encryption specified. "
                "This is a risk since encrypted data can end up in the swap. "
                "It is possible to encrypt swap as well, but this is currently not supported "
                "by kisiac. Remove the swap partition or disable encryption."
            )
        return entries

    @property
    def permissions(self) -> dict[Path, Permissions]:
        check_type("permissions key", self._config.get("permissions", {}), dict)
        permissions = {}
        for path_str, settings in self._config.get("permissions", {}).items():
            check_type(f"permissions for {path_str}", settings, dict)
            path = Path(path_str)
            permissions[path] = Permissions(
                owner=settings.get("owner"),
                group=settings.get("group"),
                read=UserSet[settings["read"]] if "read" in settings else None,
                write=UserSet[settings["write"]] if "write" in settings else None,
                execute=UserSet[settings["execute"]] if "execute" in settings else None,
                setgid=settings.get("setgid", False),
                setuid=settings.get("setuid", False),
                sticky=settings.get("sticky", False),
            )
        return permissions


def load_config(config) -> dict[Any, Any]:
    config = yte.process_yaml(config, require_use_yte=True)

    if not isinstance(config, dict):
        raise TypeError("Config has to be a mapping")
    return config
