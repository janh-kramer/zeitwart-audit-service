"""Bare-Mirror des Repos; Dateien werden je Commit ohne Checkout gelesen."""

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path


class GitError(Exception):
    pass


class Mirror:
    def __init__(self, path: Path, url: str, ssh_key: Path | None = None, timeout: int = 300):
        self.path = path
        self.url = url
        self.ssh_key = ssh_key
        self.timeout = timeout

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        if self.ssh_key:
            env["GIT_SSH_COMMAND"] = (
                f"ssh -i {shlex.quote(str(self.ssh_key))} -o IdentitiesOnly=yes -o BatchMode=yes"
            )
        return env

    def _git(self, *args: str, cwd_repo: bool = True) -> subprocess.CompletedProcess[bytes]:
        cmd = ["git"]
        if cwd_repo:
            cmd += ["--git-dir", str(self.path)]
        cmd += list(args)
        try:
            return subprocess.run(
                cmd, capture_output=True, timeout=self.timeout, env=self._env(), check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise GitError(f"git {args[0]}: Timeout nach {self.timeout}s") from exc

    def sync(self) -> None:
        """Klont beim ersten Mal (--mirror), danach fetch --prune."""
        if (self.path / "HEAD").exists():
            proc = self._git("fetch", "--prune", "--quiet", "origin")
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            proc = self._git("clone", "--mirror", "--quiet", "--", self.url, str(self.path), cwd_repo=False)
        if proc.returncode != 0:
            raise GitError(proc.stderr.decode(errors="replace").strip()[-2000:] or "git fehlgeschlagen")

    def resolve(self, ref: str) -> str | None:
        proc = self._git("rev-parse", "--verify", "--quiet", f"refs/heads/{ref}^{{commit}}")
        return proc.stdout.decode().strip() if proc.returncode == 0 else None

    def has_commit(self, sha: str) -> bool:
        return self._git("cat-file", "-e", f"{sha}^{{commit}}").returncode == 0

    def read_file(self, sha: str, path: str) -> bytes | None:
        """Inhalt von <path> im Commit <sha> oder None, wenn die Datei dort fehlt."""
        if self._git("cat-file", "-e", f"{sha}:{path}").returncode != 0:
            return None
        proc = self._git("cat-file", "blob", f"{sha}:{path}")
        if proc.returncode != 0:
            raise GitError(proc.stderr.decode(errors="replace").strip())
        return proc.stdout
