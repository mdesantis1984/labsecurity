"""Run scanner containers (compose `tools` profile) as the invoking host user."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from labsec.config import Paths
from labsec.redact import redact


def host_executable(name: str) -> str:
    """Absolute path of a host program, resolved with PATH once per call site; the lab fails closed when it is missing."""
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"{name} is required on the host (it is not on PATH)")
    return found


def _check_mount_source(src: str) -> None:
    if ":" in src or "," in src:
        raise RuntimeError(f"mount source {src!r} must not contain ':' or ',' (it would break the docker -v spec)")


@dataclass
class RunResult:
    returncode: int
    output: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def tail(self, lines: int = 12) -> str:
        return "\n".join(self.output.strip().splitlines()[-lines:])


# A docker image reference: name[:tag][@digest]. It never starts with '-', so it cannot be read as an option.
IMAGE_REFERENCE = re.compile(r"^[a-z0-9][a-z0-9._/:-]*(@sha256:[a-f0-9]{64})?$")


def image_reference(name: str) -> str:
    """`name` when it is a docker image reference; anything else (tampered compose output, a future unchecked caller) fails closed."""
    if not IMAGE_REFERENCE.match(name or ""):
        raise RuntimeError(f"not a docker image reference: {name!r}")
    return name


class Compose:
    def __init__(self, paths: Paths, known_values=()):
        self.paths = paths
        self.known_values = list(known_values)  # values to mask in captured output
        self.uid, self.gid = os.getuid(), os.getgid()

    @property
    def base(self) -> list[str]:
        root = str(self.paths.root)
        return [host_executable("docker"), "compose", "--project-directory", root, "-f", f"{root}/compose.yaml"]

    def env(self, extra: dict | None = None) -> dict:
        env = dict(os.environ)
        env["LABSEC_CONFIG_DIR"] = str(self.paths.config_dir)
        env["LABSEC_CACHE_DIR"] = str(self.paths.cache_dir)
        env.update(extra or {})
        return env

    def run_tool(
        self,
        service: str,
        command: list[str],
        *,
        mounts=(),
        env: dict | None = None,
        credentials: dict | None = None,
        entrypoint: str | None = None,
        workdir: str | None = None,
        timeout: int = 3600,
        log_path: Path | None = None,
        as_host_user: bool = True,
    ) -> RunResult:
        """`docker compose run --rm` one tool container.

        `credentials` are passed to the container by NAME only (`-e NAME`): the value travels in the
        environment of the docker client process, never in an argument list.
        """
        for src, _dst, _mode in mounts:
            _check_mount_source(str(src))
        cmd = self.base + ["--profile", "tools", "run", "--rm", "--no-deps", "-T"]
        if as_host_user:
            cmd += ["--user", f"{self.uid}:{self.gid}"]
        for src, dst, mode in mounts:
            cmd += ["-v", f"{src}:{dst}:{mode}"]
        for key, value in (env or {}).items():
            cmd += ["-e", f"{key}={value}"]
        for key in credentials or {}:
            cmd += ["-e", key]
        if entrypoint:
            cmd += ["--entrypoint", entrypoint]
        if workdir:
            cmd += ["-w", workdir]
        cmd += [service, *command]
        try:
            proc = subprocess.run(
                cmd,
                env=self.env(credentials),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
                check=False,
            )
            result = RunResult(proc.returncode, (proc.stdout or "") + (proc.stderr or ""))
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout or b""
            partial = partial.decode(errors="replace") if isinstance(partial, bytes) else partial
            result = RunResult(124, f"{partial}\ntimed out after {timeout}s")
        result.output = redact(result.output, self.known_values)
        if log_path is not None:
            log_path.write_text(result.output, encoding="utf-8")
            os.chmod(log_path, 0o600)
        return result

    def up(self, timeout: int = 900) -> RunResult:
        """`docker compose up -d --wait`: start what is down and wait for the healthchecks (never recreates healthy services)."""
        try:
            proc = subprocess.run(
                self.base + ["up", "-d", "--wait", "--wait-timeout", str(timeout)],
                env=self.env(),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout + 120,
                check=False,
            )
            result = RunResult(proc.returncode, (proc.stdout or "") + (proc.stderr or ""))
        except subprocess.TimeoutExpired:
            result = RunResult(124, f"docker compose up timed out after {timeout}s")
        result.output = redact(result.output, self.known_values)
        return result

    # -- inspection used by --doctor
    def ps(self) -> list[dict]:
        proc = subprocess.run(
            self.base + ["ps", "-a", "--format", "json"],
            env=self.env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(redact(proc.stderr.strip()) or "docker compose ps failed")
        text = proc.stdout.strip()
        if not text:
            return []
        if text.startswith("["):
            return json.loads(text)
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def images(self) -> list[str]:
        proc = subprocess.run(
            self.base + ["--profile", "tools", "config", "--images"],
            env=self.env(),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(redact(proc.stderr.strip()) or "docker compose config failed")
        return sorted({image_reference(name) for name in proc.stdout.split()})

    def image_present(self, image: str) -> bool:
        argv = [host_executable("docker"), "image", "inspect", "--", image_reference(image)]
        try:
            return subprocess.run(argv, capture_output=True, check=False, timeout=60).returncode == 0
        except subprocess.TimeoutExpired:
            return False  # a daemon that does not answer cannot vouch for the image
