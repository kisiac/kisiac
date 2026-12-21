import sys
from collections.abc import Callable
from functools import partial
from itertools import chain
from pathlib import Path

from jinja2 import Template

from kisiac import users
from kisiac.commands import cmd_to_str, run_cmd
from kisiac.common import (
    HostAgnosticPath,
    Redactor,
    UserError,
    confirm_action,
    is_in_tmux_or_screen,
    log_msg,
    multiline_input,
    provide_password,
    read_stdin_and_return_to_interactive,
)
from kisiac.config import Config
from kisiac.encryption import EncryptionSetup
from kisiac.filesystems import DeviceInfos, update_filesystems, update_permissions
from kisiac.lvm import LVMSetup
from kisiac.runtime_settings import GlobalSettings
from kisiac.system_packages import update_system_packages
from kisiac.zfs import update_zfs


def setup_config(tty=Path("/dev/tty")) -> None:
    if GlobalSettings.get_instance().non_interactive:
        content = read_stdin_and_return_to_interactive()
    else:
        content = multiline_input(
            "Paste the initial configuration (YAML format), including the repo key."
        )

    HostAgnosticPath("/etc/kisiac.yaml", sudo=True).write_text(content)


def update_host(host: str) -> None:
    if (
        not is_in_tmux_or_screen()
        and not GlobalSettings.get_instance().non_interactive
        and Config.get_instance().require_terminal_multiplexer
    ):
        raise UserError(
            "Please run this command in a tmux or screen session in order to "
            "avoid interrupted updates due to e.g. ssh failure."
        )

    config = Config.get_instance()

    run_update_hooks(host, system_hooks=config.system_pre_update_hooks)

    for file in config.files.get_files(user=None):
        log_msg("Updating system file", file.target_path, host=host, redactor=file.redactor)
        file.write(overwrite_existing=True, host=host, sudo=True)
        file.chmod(host, "u+r", "g+r", "o+r")

    update_system_packages(host)

    update_encryptions(host)

    update_lvm(host)

    update_filesystems(host)

    update_zfs(host=host, desired=config.zfs)

    users.setup_users(host=host)
    for user in config.users:
        for file in config.files.get_files(user.username):
            log_msg("Updating user file", file.target_path, host=host, redactor=file.redactor)
            # If the user already has the files, we leave him the new file as a
            # template next to the actual file, with the suffix '.updated'.
            user.fix_permissions(
                file.write(overwrite_existing=False, host=host, sudo=True), host=host
            )

    update_permissions(host)

    run_cmd(["systemctl", "daemon-reload"], host=host, sudo=True)

    run_update_hooks(
        host,
        system_hooks=config.system_post_update_hooks,
        user_hooks=config.user_post_update_hooks,
    )


def run_update_hooks(
    host: str, system_hooks: list[str], user_hooks: list[str] | None = None
) -> None:
    config = Config.get_instance()

    vars = config.vars

    for hook in system_hooks:
        log_msg("Running system update hook:", host=host)
        run_cmd(
            [Template(hook).render(vars)],
            host=host,
            sudo=True,
            shell_script=True,
            redactor=Redactor(vars.values()),
        )
    if user_hooks is not None:
        for user in config.users:
            user_vars = dict(vars) | config.user_vars(user.username)
            for hook in user_hooks:
                log_msg(
                    f"Running update hook for user {user.username}", host=host
                )
                run_cmd(
                    [Template(hook).render(user_vars)],
                    host=host,
                    user=user.username,
                    shell_script=True,
                    redactor=Redactor(user_vars.values()),
                )


def update_encryptions(host: str) -> None:
    desired = Config.get_instance().encryption
    current = EncryptionSetup.from_system(host=host, desired=desired)

    current_by_device = current.by_device()
    current_by_name = current.by_name()

    for encryption in desired:
        if encryption.name is not None:
            curr_encryption = current_by_name.get(encryption.name)
            if curr_encryption is not None and curr_encryption != encryption:
                # TODO support such changes
                raise UserError(
                    f"Encryption {encryption.name} has changed. "
                    "Modifying it via kisiac is not yet supported. "
                    f"Current: {curr_encryption}, Desired: {encryption}"
                )

    dd_cmds = []
    format_cmds = []

    for encryption in desired:
        if encryption.device not in current_by_device:
            # overwrite the header with random data
            dd_cmds.append(
                [
                    "dd",
                    "if=/dev/urandom",
                    "bs=1M",
                    "count=8",
                    f"of={encryption.device!s}",
                ]
            )
            format_cmds.append(
                [
                    "cryptsetup",
                    "luksFormat",
                    "--cipher",
                    encryption.cipher,
                    "--key-size",
                    encryption.key_size,
                    "--hash",
                    encryption.hash,
                    "--key-file",
                    "-",
                    encryption.device,
                ]
            )

    cmd_msg = cmd_to_str(*(dd_cmds + format_cmds))

    password = None
    get_password = partial(
        provide_password, "Provide encryption password.", "KISIAC_ENCRYPTION_PASSWORD"
    )

    if format_cmds and confirm_action(
        f"The following cryptsetup commands will be executed:\n{cmd_msg}"
    ):
        error_msg = "Incomplete encryption update due to error (make sure to manually fix this!)"
        password = get_password()
        for cmd in dd_cmds:
            run_cmd(cmd, host=host, sudo=True, user_error_msg=error_msg)
        for cmd in format_cmds:
            run_cmd(cmd, host=host, sudo=True, user_error_msg=error_msg, input=password)

    device_infos = DeviceInfos(host)
    encryptions_to_open = [
        encryption
        for encryption in desired
        if not device_infos.get_info_for_device(encryption.device).children
    ]

    if encryptions_to_open:
        if password is None:
            password = get_password()

        for encryption in encryptions_to_open:
            encryption.open(host, password)


def update_lvm(host: str) -> None:
    desired = Config.get_instance().lvm
    if desired is None:
        # unmanaged lvm
        return
    current = LVMSetup.from_system(host=host)
    device_infos = DeviceInfos(host)

    cmds = []

    cmds.extend(
        [
            "lvremove",
            "--yes",
            f"{vg.name}/{lv.name}",
        ]
        for vg in current.vgs.values()
        for lv in vg.lvs.values()
        if vg.name not in desired.vgs or lv.name not in desired.vgs[vg.name].lvs
    )
    cmds.extend(
        ["vgremove", "--yes", vg] for vg in current.vgs.keys() - desired.vgs.keys()
    )
    pvremove = [pv.device for pv in current.pvs - desired.pvs]
    if pvremove:
        cmds.append(["pvremove", "--yes", *pvremove])

    pvcreate = [pv.device for pv in desired.pvs - current.pvs]
    if pvcreate:
        cmds.append(["pvcreate", "--yes", *pvcreate])
    cmds.extend(
        ["vgcreate", vg.name] + [pv.device for pvs in vg.pvs.values() for pv in pvs]
        for vg_name, vg in desired.vgs.items()
        if vg_name not in current.vgs
    )

    def pvchange(pvs, *args):
        if pvs:
            cmds.append(["pvchange", *args, *pvs])

    vgs_to_update = []
    for vg_desired in desired.vgs.values():
        vg_current = current.vgs.get(vg_desired.name)
        if vg_current is not None:
            vgs_to_update.append((vg_desired, vg_current))

            # update tags
            for tag, desired_pvs in vg_desired.pvs.items():
                if tag == "untagged":
                    # support for untagged PVs
                    continue
                current_pvs = vg_current.pvs.get(tag, set())
                if tag is None:
                    pvchange(desired_pvs - current_pvs, "--deltag", f"@{tag}")
                else:
                    pvchange(current_pvs - desired_pvs, "--deltag", f"@{tag}")
                    pvchange(desired_pvs - current_pvs, "--addtag", f"@{tag}")
        else:
            for tag, pvs in vg_desired.pvs.items():
                pvchange([pv.device for pv in pvs], "--addtag", f"@{tag}")

    # update existing VGs
    for vg_desired, vg_current in vgs_to_update:
        pvs_desired = set(chain.from_iterable(vg_desired.pvs.values()))
        pvs_current = set(chain.from_iterable(vg_current.pvs.values()))
        # update pvs in vg
        pvs_to_add = pvs_desired - pvs_current
        if pvs_to_add:
            cmds.append(
                ["vgextend", vg_desired.name] + [pv.device for pv in pvs_to_add]
            )
        pvs_to_remove = pvs_current - pvs_desired
        if pvs_to_remove:
            cmds.append(
                ["vgreduce", "--yes", vg_desired.name]
                + [pv.device for pv in pvs_to_remove]
            )

    def lv_cmd(cmd: Callable, predicate: Callable):
        assert desired is not None
        cmds.extend(
            cmd(lv, vg)
            for vg in desired.vgs.values()
            for lv in vg.lvs.values()
            if predicate(lv)
            and (vg.name not in current.vgs or lv.name not in current.vgs[vg.name].lvs)
        )

    def lvcreate(lv, vg):
        return [
            "lvcreate",
            "-n",
            lv.name,
            *lv.size_arg(),
            vg.name,
            *lv.type_arg(),
            *lv.stripe_args(),
            *lv.select_arg(),
        ]

    # Create LVs and caches.
    # We first have to handle everything that is cached, in order to ensure that
    # lvm can reserve sufficient space in the PVs for the caching. Afterwards,
    # the other LVs can be created.

    # create cached LVs
    lv_cmd(lvcreate, lambda lv: lv.is_cached())

    # handle caches
    lv_cmd(
        lambda lv, vg: [
            "lvconvert",
            "--yes",
            "--type",
            "cache",
            "--cachedevice",
            f"@{lv.cache_pv_tag}",
            *lv.cache_size_arg(),
            f"{vg.name}/{lv.name}",
        ],
        lambda lv: lv.is_cached(),
    )

    # create non-cached LVs
    lv_cmd(lvcreate, lambda lv: not lv.is_cached())

    # Update existing LVs
    for vg_desired, vg_current in vgs_to_update:
        lvs_to_update = []
        for lv_desired in vg_desired.lvs.values():
            lv_current = vg_current.lvs.get(lv_desired.name)
            if lv_current is not None:
                lvs_to_update.append((lv_desired, lv_current))

        def get_size_diff(item):
            lv_desired, lv_current = item
            if lv_desired.fills_vg():
                # sort to the end because everything else should be reduced before
                return sys.maxsize
            elif lv_current.fills_vg():
                # sort to the start because we might reduce the size
                return 0
            return lv_desired.size - lv_current.size

        # update lvs in vg
        # sort such that LVs that will be made smaller come first
        # THis way, we free up space for increasing size for the other LVs
        for lv_desired, lv_current in sorted(lvs_to_update, key=get_size_diff):
            if not lv_desired.is_same_layout(lv_current):
                raise UserError(
                    f"Cannot change layout of existing LV {lv_desired.name} "
                    f"from {lv_current.layout}, stripes={lv_current.stripes}, "
                    f"stripe_size={lv_current.stripe_size} to {lv_desired.layout}, "
                    f"stripes={lv_desired.stripes}, stripe_size={lv_desired.stripe_size}. "
                    "Perform this action manually and re-run the update."
                )

            if not lv_current.is_same_size(lv_desired):
                if lv_desired.fills_vg():
                    # TODO implement this by querying!
                    log_msg(
                        f"Ensuring that LV {lv_desired.name} fills VG has to be done manually for now.",
                        host=host,
                    )
                else:
                    log_msg(
                        f"Resizing LV {lv_desired.name} from {lv_current.size} to "
                        f"{lv_desired.size}",
                        host=host,
                    )

                    device_info = device_infos.get_info_for_device(
                        vg_desired.get_lv_device(lv_desired.name)
                    )
                    resize_fs = (
                        ["--resizefs"] if device_info.fs_type is not None else []
                    )

                    cmds.append(
                        [
                            "lvresize",
                            "--yes",
                            *resize_fs,
                            *lv_desired.size_arg(),
                            f"{vg_desired.name}/{lv_desired.name}",
                        ]
                    )

    cmd_msg = cmd_to_str(*cmds)

    if cmds and confirm_action(
        f"The following LVM commands will be executed:\n{cmd_msg}\n"
        "\nProceed? If answering no, consider making the changes manually or "
        "adjust the kisiac LVM configuration."
    ):
        for cmd in cmds:
            run_cmd(
                cmd,
                host=host,
                sudo=True,
                user_error_msg="Incomplete LVM update due to error (make sure to manually fix this!)",
            )
