"""Hardening of the subprocess call sites: option injection through names, absolute executables, mount spec characters."""

import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from labsec import scope as scope_mod, tools
from labsec.appsec import AppSecError, load_appsec
from labsec.docker import Compose


# ----------------------------------------------------------------------------- 1. branch read from HEAD
def _fake_git(branch: str, commit: str = "abc123"):
    def fake(project, *args):
        out = branch if args[:2] == ("rev-parse", "--abbrev-ref") else commit
        return subprocess.CompletedProcess(args, 0, stdout=out + "\n", stderr="")

    return fake


@pytest.fixture
def git_project(tmp_path):
    (tmp_path / ".git").mkdir()
    return tmp_path


@pytest.mark.parametrize("branch", ["--since=2100", "-x", "--all", "a b", "x;y", "$(id)"])
def test_head_branch_that_is_not_a_safe_ref_fails_closed(monkeypatch, git_project, branch):
    monkeypatch.setattr(tools, "git", _fake_git(branch))
    with pytest.raises(ValueError, match="invalid branch name"):
        tools.resolve_branch(git_project, None)


@pytest.mark.parametrize("branch", ["main", "feature/x-1", "release/1.2.3", "HEAD", "user@host"])
def test_head_branch_that_is_safe_keeps_working(monkeypatch, git_project, branch):
    monkeypatch.setattr(tools, "git", _fake_git(branch))
    assert tools.resolve_branch(git_project, None) == (branch, "abc123")


def test_empty_head_branch_still_falls_back_to_head(monkeypatch, git_project):
    monkeypatch.setattr(tools, "git", _fake_git(""))
    assert tools.resolve_branch(git_project, None) == ("HEAD", "abc123")


def test_requested_branch_rules_are_unchanged(monkeypatch, git_project):
    monkeypatch.setattr(tools, "git", _fake_git("main"))
    with pytest.raises(ValueError, match="invalid branch name '--since=2100'"):
        tools.resolve_branch(git_project, "--since=2100")
    assert tools.resolve_branch(git_project, "develop") == ("develop", "abc123")


def test_no_git_repository_is_unchanged(tmp_path):
    assert tools.resolve_branch(tmp_path, None) == ("no-git", None)
    assert tools.resolve_branch(tmp_path, "x") == ("x", None)


# ----------------------------------------------------------------------------- 2. dotnet targets
def test_dotnet_targets_never_start_with_a_dash(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "-p:evil.csproj").write_text("")
    (tmp_path / "sub" / "-x.csproj").write_text("")
    (tmp_path / "ok.csproj").write_text("")
    targets = tools._dotnet_targets(tmp_path)
    assert targets == ["./-p:evil.csproj", "./ok.csproj", "./sub/-x.csproj"]


def test_dotnet_solution_target_is_prefixed(tmp_path):
    (tmp_path / "-App.sln").write_text("")
    (tmp_path / "ok.csproj").write_text("")
    assert tools._dotnet_targets(tmp_path) == ["./-App.sln"]


def test_dotnet_script_refuses_a_target_that_is_not_dot_slash():
    assert tools.DOTNET_SCRIPT.count('case "$target" in ./*)') == 2
    assert tools.DOTNET_SCRIPT.count('dotnet build "$target"') == 2


# ----------------------------------------------------------------------------- 3. absolute docker and rsync
def _compose(tmp_path):
    return Compose(SimpleNamespace(root=tmp_path, config_dir=tmp_path, cache_dir=tmp_path))


def test_compose_base_uses_the_absolute_docker_path(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    base = _compose(tmp_path).base
    assert base[:2] == ["/opt/bin/docker", "compose"]


def test_compose_without_docker_fails_clearly(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="docker is required on the host"):
        _compose(tmp_path).base
    with pytest.raises(RuntimeError, match="docker is required on the host"):
        _compose(tmp_path).image_present("x:1")


def test_image_present_runs_the_absolute_docker(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: seen.append((cmd, kw.get("timeout"))) or subprocess.CompletedProcess(cmd, 0))
    assert _compose(tmp_path).image_present("x:1") is True
    # `--` ends the options, so no name can be read as one; a hung daemon cannot block --doctor forever.
    assert seen == [(["/opt/bin/docker", "image", "inspect", "--", "x:1"], 60)]


@pytest.mark.parametrize("bad", ["-x", "--format={{.Id}}", "a b", "", "x;id"])
def test_image_names_that_are_not_docker_references_fail_closed(monkeypatch, tmp_path, bad):
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, stdout=f"ok:1\n{bad}\n", stderr=""))
    with pytest.raises(RuntimeError, match="not a docker image reference"):
        _compose(tmp_path).image_present(bad)
    if bad and " " not in bad:  # `images()` splits on whitespace, so "a b" is two valid names there
        with pytest.raises(RuntimeError, match="not a docker image reference"):
            _compose(tmp_path).images()
    assert all("inspect" not in c for c in seen)


def test_a_hung_docker_counts_as_a_missing_image(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    def hang(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])
    monkeypatch.setattr(subprocess, "run", hang)
    assert _compose(tmp_path).image_present("x:1") is False


def test_sync_work_copy_uses_absolute_rsync_and_double_dash(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b""))
    project, work = tmp_path / "-proj", tmp_path / "work"
    scope_mod.sync_work_copy(project, work, scope_mod.Scope(files=["a.py"]))
    (cmd,) = seen
    assert cmd[0] == "/opt/bin/rsync"
    assert cmd[-3:] == ["--", f"{project}/", f"{work}/"]
    assert "--files-from=-" in cmd[:-3]


def test_sync_work_copy_without_rsync_fails_clearly(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="rsync is required on the host"):
        scope_mod.sync_work_copy(tmp_path / "p", tmp_path / "w", scope_mod.Scope(files=["a.py"]))


def test_sync_work_copy_failure_message_is_unchanged(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 23, stdout=b"", stderr=b"boom"))
    with pytest.raises(RuntimeError, match=r"rsync failed \(23\): boom"):
        scope_mod.sync_work_copy(tmp_path / "p", tmp_path / "w", scope_mod.Scope(files=["a.py"]))


# ----------------------------------------------------------------------------- 4. ':' and ',' in mount specs
@pytest.mark.parametrize("name", ["a:b", "a,b", "rules,extra", "c:/x"])
def test_appsec_rules_path_with_colon_or_comma_is_rejected(tmp_path, name):
    (tmp_path / "rules").mkdir()
    (tmp_path / ".appsec.yml").write_text(f'rules:\n  - "{name}"\n')
    with pytest.raises(AppSecError, match=r"\.appsec\.yml: rules path .* must not contain ':' or ','"):
        load_appsec(tmp_path)


def test_appsec_existing_rules_path_still_loads(tmp_path):
    (tmp_path / "my rules").mkdir()
    (tmp_path / ".appsec.yml").write_text('rules:\n  - "my rules"\n')
    assert load_appsec(tmp_path).rules == ["my rules"]


@pytest.mark.parametrize("src", ["/work/a:b", "/work/a,b"])
def test_run_tool_rejects_mount_source_with_colon_or_comma(monkeypatch, tmp_path, src):
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")

    def boom(*args, **kwargs):
        raise AssertionError("docker must not run")

    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(RuntimeError, match=r"mount source .* must not contain ':' or ','"):
        _compose(tmp_path).run_tool("x", ["y"], mounts=[(src, "/work", "ro")])


def test_run_tool_runs_a_normal_mount(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name: f"/opt/bin/{name}")
    monkeypatch.setattr(
        subprocess, "run", lambda cmd, **kw: seen.append(cmd) or subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
    )
    result = _compose(tmp_path).run_tool("svc", ["go"], mounts=[(str(tmp_path / "w x"), "/work", "ro")])
    assert result.ok
    assert f"{tmp_path / 'w x'}:/work:ro" in seen[0]
    assert seen[0][0] == "/opt/bin/docker"
