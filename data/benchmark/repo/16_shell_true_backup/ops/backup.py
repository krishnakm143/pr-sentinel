import subprocess
from pathlib import Path


def backup(src: Path, dest: Path) -> None:
    subprocess.run(f"tar czf {dest} {src}", shell=True, check=True)
