import os
import subprocess


def host_up(host: str) -> bool:
    return os.system("ping -c 1 -W 1 " + host) == 0


def disk_usage() -> str:
    return subprocess.run(["df", "-h"], capture_output=True, text=True, check=True).stdout
