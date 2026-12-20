import grp
import pwd

from kisiac.commands import run_cmd
from kisiac.common import HostAgnosticPath, log_msg
from kisiac.config import Config


def setup_users(host: str) -> None:
    managed_users = [user for user in Config.get_instance().users if user.managed]

    groups = {group for user in managed_users for group in user.secondary_groups} | {
        user.primary_group for user in managed_users
    }

    for group in groups:
        # create group if it does not exist
        if run_cmd(["getent", "group", group], check=False, host=host).returncode == 2:
            run_cmd(["groupadd", group], host=host, sudo=True)

    for user in managed_users:
        # create user if it does not exist
        if not is_existing_user(user.username):
            group_arg = []
            if user.secondary_groups:
                group_arg = ["-G", ",".join(user.secondary_groups)]

            run_cmd(
                [
                    "useradd",
                    "-g",
                    user.primary_group,
                    *group_arg,
                    "--shell",
                    "/bin/bash",
                    "-m",
                    user.username,
                ],
                host=host,
                sudo=True,
            )
        else:
            log_msg("Updating user", user.username, host=host)

        sshdir = HostAgnosticPath(f"~{user.username}/.ssh", host=host, sudo=True)
        sshdir.mkdir()
        sshdir.chown(user.username, user.primary_group)
        sshdir.chmod("u=rwx", "g-rwx", "o-rwx")
        auth_keys_file = sshdir / "authorized_keys"
        auth_keys_file.write_text(user.ssh_pub_key + "\n")
        user.fix_permissions([auth_keys_file.path], host=host)


def is_existing_user(username: str) -> bool:
    try:
        pwd.getpwnam(username)
        return True
    except KeyError:
        return False


def is_existing_group(groupname: str, host: str) -> bool:
    try:
        grp.getgrnam(groupname)
        return True
    except KeyError:
        return False
