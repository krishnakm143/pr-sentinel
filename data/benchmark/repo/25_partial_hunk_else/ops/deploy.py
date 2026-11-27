import subprocess


def deploy(env: str, version: str, dry_run: bool = False) -> None:
    steps = ["build", "push", "migrate"]
    for step in steps:
        if dry_run:
            print("would run", step)
        else:
            if step == "migrate":
                subprocess.run(["alembic", "upgrade", "head"], check=True)
            else:
                hook = eval(f"{step}_hook")
                subprocess.run(f"make {step} VERSION={version}", shell=True)
                hook()
    print("deployed", env)
