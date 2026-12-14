"""Cross-platform lab commands. Host Python uses only the standard library."""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def command(*args, capture=False, input=None):
    result = subprocess.run(args, cwd=ROOT, check=True, text=True,
                            stdout=subprocess.PIPE if capture else None, input=input)
    return result.stdout.strip() if capture else None


def compose(*args, capture=False, input=None):
    return command("docker", "compose", *args, capture=capture, input=input)


def validate():
    config = json.loads(compose("--profile", "setup", "--profile", "test", "config", "--format", "json", capture=True))
    for name, service in config["services"].items():
        if service.get("ports") or service.get("privileged"):
            raise ValueError("Lab must not expose host ports or use privileged containers")
        if not service.get("read_only") or "ALL" not in service.get("cap_drop", []):
            raise ValueError("Containers require read-only rootfs and dropped capabilities")
        if "no-new-privileges:true" not in service.get("security_opt", []):
            raise ValueError("Privilege escalation must be disabled")
        if not service.get("mem_limit") or not service.get("pids_limit"):
            raise ValueError("Containers require memory and PID limits")
        if name != "pki" and (service.get("user", "").split(":")[0] in ("", "0", "root") or service.get("cap_add")):
            raise ValueError("Runtime containers must be non-root without added capabilities")
        if name in ("service-a", "service-b"):
            mounts = {volume["source"] for volume in service.get("volumes", [])}
            expected = "a-id" if name == "service-a" else "b-id"
            if mounts != {expected}:
                raise ValueError("Workload may mount only its own identity")
    if not config["networks"]["lab"].get("internal"):
        raise ValueError("Lab network must have no external routing")
    print("Compose security invariants: PASS", flush=True)


def metadata():
    try:
        # Trust this explicit workspace only for these read-only metadata commands.
        revision = command("git", "-c", f"safe.directory={ROOT.as_posix()}", "rev-parse", "HEAD", capture=True)
        if command("git", "-c", f"safe.directory={ROOT.as_posix()}", "status", "--porcelain", capture=True):
            revision += "-dirty"
    except subprocess.CalledProcessError:
        revision = "uncommitted"
    values = {"revision": revision}
    for key, service in (("runtime_image", "service-a"), ("bao_image", "bao"), ("db_image", "db")):
        # Digest pulls need not create tag aliases; record the actual running image.
        container = compose("ps", "-q", service, capture=True)
        if not container:
            raise ValueError("Evidence requires running services")
        values[key] = command("docker", "inspect", container, "--format", "{{.Image}}", capture=True)
    compose("run", "--rm", "-T", "experiment", "python", "-m", "lab.evidence", "metadata", input=json.dumps(values))


def export():
    data = json.loads(compose("run", "--rm", "-T", "experiment", "python", "-m", "lab.evidence", "export", capture=True))
    if not re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z\.json", data["filename"]):
        raise ValueError("Invalid report filename")
    directory = ROOT / "evidence" / "runs"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / data["filename"]).write_text(json.dumps(data["report"], indent=2) + "\n", encoding="utf-8")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in {"setup", "test", "resume", "down", "validate"}:
        raise SystemExit("Usage: python tools/lab.py setup|test|resume|down|validate")
    action = sys.argv[1]
    if action == "down":
        compose("--profile", "setup", "--profile", "test", "down")
        return
    validate()
    if action == "validate":
        return
    if action == "setup":
        compose("build")
        compose("run", "--rm", "pki")
        compose("up", "-d", "bao", "db")
        compose("run", "--rm", "configure")
        compose("up", "-d", "service-a", "service-b")
    elif action == "resume":
        compose("up", "-d", "bao", "db")
        compose("run", "--rm", "configure", "python", "-m", "lab.bootstrap", "unseal")
        compose("up", "-d", "service-a", "service-b")
    else:
        command(sys.executable, "-m", "unittest", "discover", "-s", "tools", "-p", "test_*.py", "-v")
        compose("build")
        compose("run", "--rm", "unit")
        compose("up", "-d", "service-a", "service-b")
        metadata()
        try:
            compose("run", "--rm", "experiment")
        finally:
            export()


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, ValueError, OSError):
        raise SystemExit("Lab command failed. State is preserved; no volumes were removed.") from None
