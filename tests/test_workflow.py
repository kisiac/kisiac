import os
import re
import subprocess
from pathlib import Path

import yaml


def test_loop_setup_uses_available_devices(tmp_path) -> None:
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / ".github/workflows/test.yml").read_text())
    steps = workflow["jobs"]["test"]["steps"]
    loop_step = next(
        i for i, step in enumerate(steps) if step.get("name") == "fake block device"
    )
    repo_step = next(
        i for i, step in enumerate(steps) if step.get("name") == "setup test data"
    )
    assert loop_step < repo_step

    relative_config = Path(".test/repo/infrastructure/all/hosts/all/kisiac.yaml")
    original_config = "".join(f"device{i}: /dev/loop{i}\n" for i in range(8))
    original_config += "unrelated: /dev/loop10\n"
    config = tmp_path / relative_config
    config.parent.mkdir(parents=True)
    config.write_text(original_config)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    commands = {
        "sudo": 'exec "$@"',
        "head": "exit 0",
        "blockdev": "exit 0",
        "losetup": (
            '[ "$1" = "--find" ] && [ "$2" = "--show" ] || exit 1\n'
            'index="${3##*kisiac-zeroes}"\n'
            'if [ "$index" = 0 ]; then echo /dev/loop7; '
            'else echo "/dev/loop$((index - 1))"; fi'
        ),
    }
    for name, body in commands.items():
        executable = bin_dir / name
        executable.write_text(f"#!/bin/bash\n{body}\n")
        executable.chmod(0o755)
    env = os.environ | {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "RUNNER_TEMP": str(tmp_path),
    }

    subprocess.run(
        ["bash", "-e", "-c", steps[loop_step]["run"]],
        cwd=tmp_path,
        env=env,
        check=True,
    )

    devices = [7, 0, 1, 2, 3, 4, 5, 6]
    expected = re.sub(
        r"/dev/loop([0-7])\b",
        lambda match: f"/dev/loop{devices[int(match.group(1))]}",
        original_config,
    )
    assert config.read_text() == expected
