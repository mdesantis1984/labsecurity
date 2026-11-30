"""Tool runners. Each one analyzes a copy (or a read-only mount) of the project, never the project itself."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from labsec import reports, scope as scope_mod, standards
from labsec.appsec import AppSecConfig
from labsec.config import Paths, private_dir
from labsec.docker import Compose
from labsec.guard import ensure_loopback
from labsec.sonar import SonarClient

# Languages that have community Opengrep rules in the image, mapped to the rule directories to load.
RULE_DIRS = {
    "csharp": ["csharp"],
    "typescript": ["typescript", "javascript"],
    "javascript": ["javascript", "typescript"],
    "python": ["python"],
    "go": ["go"],
    "java": ["java"],
    "kotlin": ["kotlin"],
    "php": ["php"],
    "ruby": ["ruby"],
    "dockerfile": ["dockerfile"],
    "terraform": ["terraform"],
}
SAFE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@+-]*$")

DOTNET_SCRIPT = r"""
umask 077
mkdir -p "$LABSEC_SARIF_DIR"
# The token only reaches the scanner through a short-lived settings file inside the container.
SETTINGS=$(mktemp -t --suffix=.xml labsec-XXXXXX)  # the container's own temp dir, never the host's
trap 'rm -f "$SETTINGS"' EXIT
printf '<SonarQubeAnalysisProperties xmlns="http://www.sonarsource.com/msbuild/integration/2015/1">\n<Property Name="sonar.token">%s</Property>\n</SonarQubeAnalysisProperties>\n' "$SONAR_TOKEN" > "$SETTINGS"
# Pass 1 (security): SDK security rules + SecurityCodeScan + Meziantou, one SARIF per project; labsec/reports.py keeps the
# security rules for DefectDojo. It must not run inside begin/end: the scanner relies on its own ErrorLog property,
# which the SARIF log would replace.
while IFS= read -r target; do
  [ -n "$target" ] || continue
  case "$target" in ./*) ;; *) echo "refusing target without ./ prefix: $target" >&2; exit 2 ;; esac
  dotnet build "$target" --nologo --no-incremental \
    -p:CustomAfterMicrosoftCommonTargets=/opt/labsec/labsec.targets \
    -p:LabsecSarifDir="$LABSEC_SARIF_DIR"
done <<< "$LABSEC_TARGETS"
# Pass 2 (quality): the instrumented build that feeds SonarQube. AnalysisMode=All, Meziantou.Analyzer and Roslynator.Analyzers
# are loaded here (labsec-quality.targets); the scanner imports what they report as SonarQube external issues.
EXTRA=()
[ -z "${LABSEC_EXTERNAL_ISSUES:-}" ] || EXTRA+=("/d:sonar.externalIssuesReportPaths=$LABSEC_EXTERNAL_ISSUES")
dotnet sonarscanner begin /k:"$LABSEC_SLUG" /n:"$LABSEC_SLUG" /d:sonar.host.url="$SONAR_HOST_URL" /d:sonar.scm.disabled=true "${EXTRA[@]}" /s:"$SETTINGS"
while IFS= read -r target; do
  [ -n "$target" ] || continue
  case "$target" in ./*) ;; *) echo "refusing target without ./ prefix: $target" >&2; exit 2 ;; esac
  dotnet build "$target" --nologo --no-incremental \
    -p:CustomAfterMicrosoftCommonTargets=/opt/labsec/labsec-quality.targets
done <<< "$LABSEC_TARGETS"
dotnet sonarscanner end
"""


@dataclass
class ToolOutcome:
    name: str
    status: str  # ok | failed | skipped
    reason: str | None = None
    report: Path | None = None
    scan_type: str | None = None
    test_title: str | None = None
    detail: dict = field(default_factory=dict)
    artifact: Path | None = None  # a file kept next to the raw outputs and never imported (the Syft SBOM)


@dataclass
class Ctx:
    paths: Paths
    compose: Compose
    project: Path
    slug: str
    branch: str
    commit: str | None
    run_id: str
    run_dir: Path
    appsec: AppSecConfig
    langs: dict[str, int]
    sonar_token: str
    sonar: SonarClient
    project_vars: dict
    log: Callable[[str], None]
    started: datetime
    scope: scope_mod.Scope | None = None

    @property
    def raw(self) -> Path:
        return self.run_dir / "raw"

    @property
    def work(self) -> Path:
        return self.paths.work_dir(self.slug)

    @property
    def is_git(self) -> bool:
        return (self.project / ".git").exists()


# ----------------------------------------------------------------------------- registry
@dataclass(frozen=True)
class ToolSpec:
    """One row of the tool table: what it is called, which function runs it, what it looks for and how it is imported.

    `category` is the primary kind of finding (sast, secrets, sca, iac, sbom, quality, dast); `secondary` lists the
    other kinds the tool also reports. `scan_type` and `test_title` say how the report enters DefectDojo; DefectDojo
    closes old findings per test type, so no two rows may share one. For a normal scan type the test type is the scan
    type. SARIF is a dynamic type: DefectDojo 3.5.300 names it "<driver name> Scan (SARIF)" after the first run's
    `tool.driver.name` in the report (dojo/tools/sarif/parser.py get_tests, dojo/importers/base_importer.py
    consolidate_dynamic_tests), so `test_title` only names the Test and does NOT scope closing: two SARIF rows stay
    apart only while their reports carry different driver names (zizmor: "zizmor"; the Roslyn logs: the compiler's
    name; tests/unit/test_new_tools.py pins it). `runner` is the name of the function in this module
    that runs the tool, or None when another runner returns its outcome (dotnet-analyzers comes out of `run_sonar`).
    """

    name: str
    runner: str | None
    category: str
    scan_type: str | None = None
    test_title: str | None = None
    secondary: tuple[str, ...] = ()

    @property
    def categories(self) -> tuple[str, ...]:
        return (self.category, *self.secondary)


# Order is the run order: ESLint runs before SonarQube because its report is imported there as external issues.
TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("opengrep", "run_opengrep", "sast", "Semgrep JSON Report", "opengrep"),
    ToolSpec("gitleaks", "run_gitleaks", "secrets", "Gitleaks Scan", "gitleaks"),
    ToolSpec("trufflehog", "run_trufflehog", "secrets", "Trufflehog Scan", "trufflehog"),
    ToolSpec("trivy", "run_trivy", "sca", "Trivy Scan", "trivy", secondary=("iac", "container")),
    ToolSpec("osv-scanner", "run_osv_scanner", "sca", "OSV Scan", "osv-scanner"),
    ToolSpec("zizmor", "run_zizmor", "iac", "SARIF", "zizmor"),
    ToolSpec("hadolint", "run_hadolint", "iac", "Hadolint Dockerfile check", "hadolint"),
    ToolSpec("syft", "run_syft", "sbom"),
    ToolSpec("eslint", "run_eslint", "sast", "ESLint Scan", "eslint"),
    ToolSpec("sonarqube", "run_sonar", "quality", "SonarQube Scan", "sonarqube"),
    ToolSpec("dotnet-analyzers", None, "sast", "SARIF", "dotnet-analyzers"),
    ToolSpec("zap", "run_zap", "dast", "ZAP Scan", "zap"),
)


def spec(name: str) -> ToolSpec:
    for row in TOOLS:
        if row.name == name:
            return row
    raise KeyError(name)


# ----------------------------------------------------------------------------- categories (D5)
# What `scan --category` accepts, in the order the tools and the docs list them. A tool runs when ANY of its categories
# is selected; with no selection every tool runs, which is the full lap and the only thing the gate accepts.
CATEGORIES: dict[str, str] = {
    "secrets": "Credentials in the code and in the git history (verified ones are Critical).",
    "sast": "Static analysis of the source: injection, XSS, unsafe APIs, .NET security analyzers.",
    "quality": "Code quality and maintainability (SonarQube).",
    "sca": "Known vulnerabilities in third-party dependencies.",
    "iac": "Infrastructure as code: Dockerfiles, GitHub Actions workflows and configuration files.",
    "container": "Container and image configuration findings.",
    "dast": "Dynamic scan of a running application on loopback (ZAP; needs a target in .appsec.yml).",
    "sbom": "Software bill of materials of the project (saved in the run folder, nothing is imported).",
}
PARTIAL_REASON = "category not selected"


class CategoryError(ValueError):
    """An unknown or empty category name. The message lists the valid ones."""


def valid_categories() -> str:
    return "valid categories: " + ", ".join(CATEGORIES)


def parse_categories(values) -> tuple[str, ...] | None:
    """`--category` values (each one may be a comma list) -> the selected categories in table order, or None for all."""
    if not values:
        return None
    chosen: set[str] = set()
    for value in values:
        for token in str(value).split(","):
            name = token.strip().lower()
            if name not in CATEGORIES:
                what = f"unknown category {name!r}" if name else "empty category name"
                raise CategoryError(f"{what}; {valid_categories()}")
            chosen.add(name)
    return tuple(name for name in CATEGORIES if name in chosen)


def tools_for(categories) -> list[str]:
    """Names of the registry tools selected by `categories` (None = all), in run order."""
    if categories is None:
        return [row.name for row in TOOLS]
    wanted = set(categories)
    return [row.name for row in TOOLS if wanted & set(row.categories)]


def runner_names(categories, csharp: bool = False) -> set[str]:
    """Runners to execute. On a C# project the SonarQube runner also produces dotnet-analyzers, so it runs for either.
    Whenever SonarQube runs, ESLint runs first: its report enters SonarQube as external issues, and an import without
    them would close the ESLint-origin issues SonarQube already holds (that import is not limited to the selection)."""
    names = set(tools_for(categories))
    if "dotnet-analyzers" in names and csharp:
        names.add("sonarqube")
    if "sonarqube" in names:
        names.add("eslint")
    return names


def needs_sonar(categories, csharp: bool) -> bool:
    """SonarQube must be UP only when a selected category runs it: `quality`, or `sast` on a C# project."""
    names = set(tools_for(categories))
    return "sonarqube" in names or ("dotnet-analyzers" in names and csharp)


def not_evaluated(categories) -> list[str]:
    selected = set(CATEGORIES if categories is None else categories)
    return [name for name in CATEGORIES if name not in selected]


def trivy_note(categories) -> str | None:
    """Trivy always runs whole: its scanners share one DefectDojo test, so a run limited to `vuln` or to `misconfig`
    would close the other half's findings on import. Said in the tool row whenever it ran for a subset of its kinds."""
    if categories is None or set(spec("trivy").categories) <= set(categories):
        return None
    return (
        f"ran whole (scanners {TRIVY_SCANNERS}), not limited to the selected categories: "
        "its scanners share one DefectDojo test and a limited import would close the other scanners' findings"
    )


def list_categories() -> list[dict]:
    """The `--list-categories` data: every category with its primary tools, the tools that only partly cover it and a description."""
    return [
        {
            "name": name,
            "description": description,
            "tools": [row.name for row in TOOLS if row.category == name],
            "also": [row.name for row in TOOLS if name in row.secondary],
        }
        for name, description in CATEGORIES.items()
    ]


def runners() -> list[tuple[str, Callable]]:
    """(name, runner) in run order. Resolved on every call, so the pipeline always runs the current function."""
    module = sys.modules[__name__]
    return [(row.name, getattr(module, row.runner)) for row in TOOLS if row.runner]


def offline() -> bool:
    """`LABSEC_OFFLINE=1`: skips the tools that send data to a provider (TruffleHog's secret verification, OSV-Scanner's
    queries to api.osv.dev). It does NOT cover Trivy: Trivy downloads its vulnerability database at runtime (its command
    has no `--skip-db-update`), so it keeps using the network, or its cached copy, whatever this says."""
    return os.environ.get("LABSEC_OFFLINE", "").strip().lower() in ("1", "true", "yes")


def _scope_files(ctx: Ctx) -> list[str]:
    return list(ctx.scope.files) if ctx.scope is not None else []


_LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "Pipfile.lock", "poetry.lock",
        "uv.lock", "pdm.lock", "go.mod", "Cargo.lock", "composer.lock", "Gemfile.lock", "pom.xml", "gradle.lockfile",
        "buildscript-gradle.lockfile", "packages.lock.json", "pubspec.lock", "mix.lock", "conan.lock", "renv.lock",
    }
)
_WORKFLOW = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$")


def lockfiles(files) -> list[str]:
    """Lockfiles and manifests OSV-Scanner can read among `files` (relative POSIX paths)."""
    found = []
    for rel in files:
        name = rel.rsplit("/", 1)[-1]
        if name in _LOCKFILE_NAMES or (name.startswith("requirements") and name.endswith(".txt")):
            found.append(rel)
    return sorted(found)


def workflow_files(files) -> list[str]:
    return sorted(rel for rel in files if _WORKFLOW.match(rel))


def dockerfiles(files) -> list[str]:
    """`Dockerfile`, `*.Dockerfile` and `Containerfile` among `files`."""
    return sorted(
        rel for rel in files if (name := rel.rsplit("/", 1)[-1]) in ("Dockerfile", "Containerfile") or name.endswith(".Dockerfile")
    )


# ----------------------------------------------------------------------------- git (read-only)
def git(project: Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
    return subprocess.run(
        ["git", "-c", "safe.directory=*", "-C", str(project), *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


def tracked_files(project: Path) -> set[str] | None:
    """Paths git tracks in the project (relative, POSIX), or None when it is not a git repository."""
    if not (project / ".git").exists():
        return None
    proc = git(project, "ls-files", "-z")
    if proc.returncode != 0:
        return None
    return {path for path in proc.stdout.split("\0") if path}


def resolve_branch(project: Path, requested: str | None) -> tuple[str, str | None]:
    """Return (branch label, commit sha). Never writes to the repository."""
    if not (project / ".git").exists():
        return requested or "no-git", None
    if requested:
        if not SAFE_REF.match(requested):
            raise ValueError(f"invalid branch name {requested!r}")
        proc = git(project, "rev-parse", "--verify", "--quiet", f"{requested}^{{commit}}")
        if proc.returncode != 0:
            raise ValueError(f"branch {requested!r} not found in {project}")
        return requested, proc.stdout.strip()
    branch = git(project, "rev-parse", "--abbrev-ref", "HEAD").stdout.strip() or "HEAD"
    if not SAFE_REF.match(branch):  # it reaches `gitleaks --log-opts=` and `trufflehog --branch=`: never an option
        raise ValueError(f"invalid branch name {branch!r} (checked out in {project})")
    commit = git(project, "rev-parse", "HEAD").stdout.strip() or None
    return branch, commit


# ----------------------------------------------------------------------------- work copy
def prepare_work_copy(ctx: Ctx) -> None:
    """Copy exactly the scan scope (see labsec.scope) into the disposable work directory."""
    if shutil.which("rsync") is None:
        raise RuntimeError("rsync is required on the host (it builds the disposable work copy)")
    if ctx.scope is None:
        ctx.scope = scope_mod.build_scope(ctx.project, ctx.appsec.exclude)
    scope_mod.sync_work_copy(ctx.project, private_dir(ctx.work), ctx.scope)


def _tool_dir(ctx: Ctx, name: str) -> Path:
    return private_dir(ctx.raw / name)


def _out_mount(ctx: Ctx):
    return (str(ctx.raw), "/out", "rw")


def _zap_home(zap_dir: Path) -> str:
    """ZAP mounts only its own folder: its HOME is a 0700 folder inside it."""
    home = zap_dir / ".home"
    home.mkdir(mode=0o700, exist_ok=True)
    home.chmod(0o700)
    return "/zap/wrk/.home"


def _home(ctx: Ctx, inside: str = "/out") -> str:
    """HOME for a scanner container: a 0700 folder of the private run directory (mounted at `inside`), never a shared /tmp.
    The tools write only settings and caches there; it lives and goes with the run directory."""
    home = ctx.raw / ".home"
    home.mkdir(mode=0o700, exist_ok=True)
    home.chmod(0o700)
    return f"{inside}/.home"


# ----------------------------------------------------------------------------- runners
def run_opengrep(ctx: Ctx) -> ToolOutcome:
    wanted: list[str] = []
    for lang in ctx.langs:
        for rule_dir in RULE_DIRS.get(lang, []):
            if rule_dir not in wanted:
                wanted.append(rule_dir)
    mounts = [(str(ctx.work), "/src", "ro"), _out_mount(ctx)]
    configs = [f"/opt/labsec/rules/{d}" for d in wanted]
    custom = ctx.paths.root / "rules" / "opengrep"
    if custom.is_dir() and any(custom.rglob("*.y*ml")):
        mounts.append((str(custom), "/rules/custom", "ro"))
        configs.append("/rules/custom")
    # Opt-in rules (INFO, outside the gate) load only when LABSEC_OPTIN=1.
    optin = os.environ.get("LABSEC_OPTIN") == "1"
    optin_dir = ctx.paths.root / "rules" / "optin"
    if optin and optin_dir.is_dir() and any(optin_dir.rglob("*.y*ml")):
        mounts.append((str(optin_dir), "/rules/optin", "ro"))
        configs.append("/rules/optin")
    for index, rel in enumerate(ctx.appsec.rules):
        mounts.append((str((ctx.project / rel).resolve()), f"/rules/extra{index}", "ro"))
        configs.append(f"/rules/extra{index}")
    if not configs:
        return ToolOutcome("opengrep", "skipped", reason="no language with Opengrep rules detected")
    command = ["scan", "--taint-intrafile", "--json", "--output", "/out/opengrep.json", ]
    command += ["--disable-version-check", "--quiet"]
    for config in configs:
        command += ["--config", config]
    command.append(".")
    result = ctx.compose.run_tool(
        "opengrep",
        command,
        mounts=mounts,
        env={"HOME": _home(ctx)},
        workdir="/src",
        log_path=ctx.raw / "opengrep.log",
    )
    report = ctx.raw / "opengrep.json"
    if not result.ok or not report.is_file():
        return ToolOutcome("opengrep", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    reports.normalize_opengrep(report)
    extra = standards.augment_report(report, ctx.work, optin=optin, tracked=tracked_files(ctx.project))
    if extra:
        ctx.log(f"standards checks: {extra} finding(s) added to the Opengrep report")
    return ToolOutcome("opengrep", "ok", report=report, scan_type=spec("opengrep").scan_type, test_title="opengrep")


def run_eslint(ctx: Ctx) -> ToolOutcome:
    """LabSecurity's own ESLint config over the work copy (the project's config and inline disables are ignored)."""
    if not (ctx.langs.get("typescript") or ctx.langs.get("javascript")):
        return ToolOutcome("eslint", "skipped", reason="no TypeScript or JavaScript detected")
    command = [
        "--config", "/opt/labsec/eslint/eslint.config.mjs",
        "--no-inline-config",
        "--format", "json",
        "--output-file", "/out/eslint-raw.json",
        ".",
    ]
    result = ctx.compose.run_tool(
        "eslint",
        command,
        mounts=[(str(ctx.work), "/src", "ro"), _out_mount(ctx)],
        env={"HOME": _home(ctx)},
        workdir="/src",
        log_path=ctx.raw / "eslint.log",
    )
    raw = ctx.raw / "eslint-raw.json"
    # ESLint exits 1 when it reports errors: that is a normal result. Exit 2 (or no report) is a tool failure.
    if result.returncode not in (0, 1) or not raw.is_file():
        return ToolOutcome("eslint", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    counts = reports.split_eslint(raw, ctx.raw / "eslint.json", ctx.raw / "eslint-sonar.json")
    ctx.log(f"  eslint: {counts['security']} security and {counts['quality']} quality findings")
    return ToolOutcome("eslint", "ok", report=ctx.raw / "eslint.json", scan_type=spec("eslint").scan_type, test_title="eslint", detail=dict(counts))


GITLEAKS_CONFIG = "config/gitleaks.toml"


def git_metadata_mounts(project: Path) -> list[tuple[str, str, str]]:
    """Extra read-only mount a linked git worktree needs. Its `.git` is a file (`gitdir: <path>`) that points into the
    main repository's `.git/worktrees/<name>`; mounted alone at /repo it dangles and `git` fails. The main `.git` goes in
    read-only at its own host path so that pointer resolves. A normal repository (`.git` is a directory) needs nothing."""
    pointer = Path(project) / ".git"
    if not pointer.is_file():
        return []
    try:
        line = pointer.read_text(errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return []
    if not line.startswith("gitdir:"):
        return []
    gitdir = Path(line.split(":", 1)[1].strip())
    if not gitdir.is_absolute():
        gitdir = Path(project) / gitdir
    # The scanned repository writes its own .git file, so only a layout `git worktree add` makes is accepted:
    # <common>/worktrees/<name> with a real repository at <common> and a back-pointer to this project's .git.
    try:
        gitdir = gitdir.resolve(strict=True)
        common = (gitdir / (gitdir / "commondir").read_text().strip()).resolve(strict=True)
        back = Path((gitdir / "gitdir").read_text().strip()).resolve()
    except (OSError, ValueError):
        return []
    if (
        gitdir.parent != common / "worktrees"
        or not (common / "HEAD").is_file()
        or not (common / "objects").is_dir()
        or back != pointer.resolve()
    ):
        return []
    return [(str(common), str(common), "ro")]


def run_gitleaks(ctx: Ctx) -> ToolOutcome:
    # LabSecurity's own config (defaults + custom rules), explicit so a project's .gitleaks.toml cannot weaken it.
    config_mount = (str(ctx.paths.root / GITLEAKS_CONFIG), "/config/gitleaks.toml", "ro")
    if ctx.is_git:
        mounts = [(str(ctx.project), "/repo", "ro"), _out_mount(ctx), config_mount, *git_metadata_mounts(ctx.project)]
        command = ["git", "/repo", f"--log-opts={ctx.branch}"]
        env = {"HOME": _home(ctx), "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
    else:
        mounts = [(str(ctx.work), "/repo", "ro"), _out_mount(ctx), config_mount]
        command = ["dir", "/repo"]
        env = {"HOME": _home(ctx)}
    command += [
        "--config",
        "/config/gitleaks.toml",
        "--redact",
        "--report-format",
        "json",
        "--report-path",
        "/out/gitleaks.json",
        "--exit-code",
        "0",
        "--no-banner",
    ]
    result = ctx.compose.run_tool("gitleaks", command, mounts=mounts, env=env, log_path=ctx.raw / "gitleaks.log")
    report = ctx.raw / "gitleaks.json"
    if not result.ok or not report.is_file():
        return ToolOutcome("gitleaks", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    reports.normalize_gitleaks(report)
    return ToolOutcome("gitleaks", "ok", report=report, scan_type=spec("gitleaks").scan_type, test_title="gitleaks")


TRIVY_SCANNERS = "vuln,misconfig"  # secrets stay with Gitleaks (history-aware); licence findings are not security rules


def trivy_command() -> list[str]:
    return [
        "fs",
        "--scanners",
        TRIVY_SCANNERS,
        "--format",
        "json",
        "--output",
        "/out/trivy.json",
        "--no-progress",
        # Package caches and local SDKs hold third-party *.deps.json files: their CVEs are not the project's findings.
        # (The work copy already leaves gitignored directories out; this is the second line of defence.)
        "--skip-dirs",
        "**/.cache",
        "--skip-dirs",
        "**/.toolchain",
        "--timeout",
        "20m",
        "/src",
    ]


def run_trivy(ctx: Ctx) -> ToolOutcome:
    command = trivy_command()
    result = ctx.compose.run_tool(
        "trivy",
        command,
        mounts=[(str(ctx.work), "/src", "ro"), _out_mount(ctx)],
        log_path=ctx.raw / "trivy.log",
    )
    report = ctx.raw / "trivy.json"
    if not result.ok or not report.is_file():
        return ToolOutcome("trivy", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    return ToolOutcome("trivy", "ok", report=report, scan_type=spec("trivy").scan_type, test_title="trivy")


def _dotnet_targets(work: Path) -> list[str]:
    """Relative targets, always `./`-prefixed so a file name starting with '-' is never read as a dotnet option."""
    solutions = sorted(p for p in work.rglob("*") if p.suffix in (".sln", ".slnx"))
    if solutions:
        return [f"./{solutions[0].relative_to(work)}"]
    return [f"./{p.relative_to(work)}" for p in sorted(work.rglob("*.csproj"))[:20]]


def run_sonar(ctx: Ctx) -> list[ToolOutcome]:
    """SonarQube analysis. C# repositories go through the .NET image (also produces the CA SARIF)."""
    sonar_url_since = ctx.started
    credentials = {"SONAR_TOKEN": ctx.sonar_token}
    outcomes: list[ToolOutcome] = []
    # ESLint ran before this step: its full report (quality + security) enters SonarQube as external issues.
    external = "/out/eslint-sonar.json" if (ctx.raw / "eslint-sonar.json").is_file() else ""
    if ctx.langs.get("csharp"):
        targets = _dotnet_targets(ctx.work)
        if not targets:
            return [
                ToolOutcome("sonarqube", "failed", reason="C# detected but no .sln/.csproj found"),
                ToolOutcome("dotnet-analyzers", "failed", reason="no .sln/.csproj found"),
            ]
        result = ctx.compose.run_tool(
            "dotnet",
            ["-ceu", DOTNET_SCRIPT],
            entrypoint="bash",
            mounts=[(str(ctx.work), "/work", "rw"), _out_mount(ctx)],
            env={
                "LABSEC_SLUG": ctx.slug,
                "LABSEC_TARGETS": "\n".join(targets),
                "LABSEC_SARIF_DIR": "/out/dotnet-sarif",
                "LABSEC_EXTERNAL_ISSUES": external,
            },
            credentials=credentials,
            workdir="/work",
            log_path=ctx.raw / "dotnet.log",
        )
        sarif_files = list((ctx.raw / "dotnet-sarif").glob("*.sarif")) if (ctx.raw / "dotnet-sarif").is_dir() else []
        if not result.ok:
            reason = f"exit {result.returncode}: {result.tail(5)}"
            return [ToolOutcome("sonarqube", "failed", reason=reason), ToolOutcome("dotnet-analyzers", "failed", reason=reason)]
        if sarif_files:
            merged = ctx.raw / "dotnet-analyzers.sarif"
            reports.merge_sarif(sarif_files, merged)
            outcomes.append(
                ToolOutcome("dotnet-analyzers", "ok", report=merged, scan_type=spec("dotnet-analyzers").scan_type, test_title="dotnet-analyzers")
            )
        else:
            outcomes.append(ToolOutcome("dotnet-analyzers", "failed", reason="build produced no SARIF logs"))
    else:
        command = [
            "sonar-scanner",
            f"-Dsonar.projectKey={ctx.slug}",
            f"-Dsonar.projectName={ctx.slug}",
            "-Dsonar.projectBaseDir=/usr/src",
            "-Dsonar.sources=.",
            "-Dsonar.scm.disabled=true",
            "-Dsonar.working.directory=/out/sonar-work",
        ]
        if external:
            command.append(f"-Dsonar.externalIssuesReportPaths={external}")
        result = ctx.compose.run_tool(
            "sonar-scanner",
            command,
            mounts=[(str(ctx.work), "/usr/src", "ro"), _out_mount(ctx)],
            credentials=credentials,
            log_path=ctx.raw / "sonar-scanner.log",
        )
        if not result.ok:
            return [ToolOutcome("sonarqube", "failed", reason=f"exit {result.returncode}: {result.tail(5)}")]
    try:
        ctx.sonar.wait_for_analysis(ctx.slug, since=sonar_url_since)
        export = ctx.sonar.export_for_dojo(ctx.slug)
    except Exception as exc:  # noqa: BLE001 - reported as a tool failure
        outcomes.insert(0, ToolOutcome("sonarqube", "failed", reason=str(exc)[:300]))
        return outcomes
    import json

    report = ctx.raw / "sonarqube.json"
    report.write_text(json.dumps(export), encoding="utf-8")
    os.chmod(report, 0o600)
    outcomes.insert(
        0, ToolOutcome("sonarqube", "ok", report=report, scan_type=spec("sonarqube").scan_type, test_title="sonarqube")
    )
    return outcomes


def zap_command(zap) -> list[str]:
    """ZAP script and arguments. `-z -silent` stops the stock scripts from running `-addonupdate -addoninstall ...`:
    without it every scan would download the latest (unpinned) add-ons; with it only the add-ons baked into
    labsecurity/zap (docker/zap/Dockerfile, pinned by SHA-256) are loaded."""
    if zap.openapi_url:
        return ["zap-api-scan.py", "-t", zap.openapi_url, "-f", "openapi", "-x", "zap.xml", "-I", "-z", "-silent"]
    return ["zap-baseline.py", "-t", zap.target_url, "-x", "zap.xml", "-I", "-z", "-silent"]


def run_zap(ctx: Ctx) -> ToolOutcome:
    zap = ctx.appsec.zap
    if zap is None:
        return ToolOutcome("zap", "skipped", reason="no zap target declared in .appsec.yml")
    ensure_loopback(zap.target_url)
    if zap.openapi_url:
        ensure_loopback(zap.openapi_url)
    command = zap_command(zap)
    zap_dir = _tool_dir(ctx, "zap")
    result = ctx.compose.run_tool(
        "zap",
        command,
        mounts=[(str(zap_dir), "/zap/wrk", "rw")],
        env={"HOME": _zap_home(zap_dir)},
        workdir="/zap/wrk",
        log_path=ctx.raw / "zap.log",
        timeout=3600,
    )
    report = zap_dir / "zap.xml"
    if not report.is_file():
        return ToolOutcome("zap", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    return ToolOutcome("zap", "ok", report=report, scan_type=spec("zap").scan_type, test_title="zap")


# ----------------------------------------------------------------------------- second wave: secrets, SCA, IaC, SBOM
# Each of these tools runs from its unmodified upstream image (docs/VERSIONS.md). Where a tool prints its report on
# stdout, a two-line script inside the container sends it to /out instead, so findings never travel through the
# captured output and the log.
TRUFFLEHOG_SCRIPT = 'umask 077; exec /usr/bin/trufflehog "$@" > /out/trufflehog.jsonl'
ZIZMOR_SCRIPT = 'umask 077; exec /usr/bin/zizmor "$@" > /out/zizmor.sarif'
OSV_CONFIG = "config/osv-scanner.toml"
HADOLINT_CONFIG = "config/hadolint.yaml"


def trufflehog_command(*, is_git: bool, branch: str) -> list[str]:
    """Same scope as Gitleaks: the history reachable from the branch in a git repository, the work copy otherwise.
    Only results the provider confirmed are kept (`--results=verified`); that needs the network."""
    source = ["git", "file:///repo", f"--branch={branch}"] if is_git else ["filesystem", "/repo"]
    return ["-c", TRUFFLEHOG_SCRIPT, "sh", *source, "--results=verified", "--json", "--no-update", "--no-color"]


def run_trufflehog(ctx: Ctx) -> ToolOutcome:
    if offline():
        return ToolOutcome("trufflehog", "skipped", reason="offline: verification needs the provider")
    if ctx.is_git:
        mounts = [(str(ctx.project), "/repo", "ro"), _out_mount(ctx), *git_metadata_mounts(ctx.project)]
        env = {"HOME": _home(ctx), "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
    else:
        mounts = [(str(ctx.work), "/repo", "ro"), _out_mount(ctx)]
        env = {"HOME": _home(ctx)}
    result = ctx.compose.run_tool(
        "trufflehog",
        trufflehog_command(is_git=ctx.is_git, branch=ctx.branch),
        entrypoint="sh",
        mounts=mounts,
        env=env,
        log_path=ctx.raw / "trufflehog.log",
    )
    report = ctx.raw / "trufflehog.jsonl"
    count = None
    if report.is_file():  # scrub before anything else, also after a failed run: the file must never keep a secret value
        try:
            count = reports.normalize_trufflehog(report)
        except ValueError:
            report.unlink()
    if not result.ok or count is None:
        return ToolOutcome("trufflehog", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    return ToolOutcome("trufflehog", "ok", report=report, scan_type=spec("trufflehog").scan_type, test_title="trufflehog", detail={"verified": count})


def osv_command() -> list[str]:
    return [
        "scan", "source", "-r",
        "--config", "/config/osv-scanner.toml",
        "--format", "json",
        "--output-file", "/out/osv-scanner.json",
        "--verbosity", "warn",
        "/src",
    ]


def run_osv_scanner(ctx: Ctx) -> ToolOutcome:
    if offline():
        return ToolOutcome("osv-scanner", "skipped", reason="offline: OSV-Scanner queries api.osv.dev")
    no_sources = "no lockfile or manifest in scope"
    if not lockfiles(_scope_files(ctx)):
        return ToolOutcome("osv-scanner", "skipped", reason=no_sources)
    config = (str(ctx.paths.root / OSV_CONFIG), "/config/osv-scanner.toml", "ro")
    result = ctx.compose.run_tool(
        "osv-scanner",
        osv_command(),
        mounts=[(str(ctx.work), "/src", "ro"), _out_mount(ctx), config],
        env={"HOME": _home(ctx)},
        workdir="/src",
        log_path=ctx.raw / "osv-scanner.log",
    )
    report = ctx.raw / "osv-scanner.json"
    if result.returncode == 128 and "No package sources found" in result.output:
        return ToolOutcome("osv-scanner", "skipped", reason=no_sources)
    # Exit 1 means vulnerabilities were found: a normal result. Anything else without a report is a tool failure.
    if result.returncode not in (0, 1) or not report.is_file():
        return ToolOutcome("osv-scanner", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    reports.normalize_osv(report)
    return ToolOutcome("osv-scanner", "ok", report=report, scan_type=spec("osv-scanner").scan_type, test_title="osv-scanner")


def zizmor_command() -> list[str]:
    """Offline audits only: no GitHub token reaches the container and the service has no network."""
    return [
        "-c", ZIZMOR_SCRIPT, "sh",
        "--offline", "--no-config", "--no-ignores", "--no-exit-codes", "--no-progress",
        "--format", "sarif",
        "/src",
    ]


def run_zizmor(ctx: Ctx) -> ToolOutcome:
    if not workflow_files(_scope_files(ctx)):
        return ToolOutcome("zizmor", "skipped", reason="no .github/workflows in scope")
    result = ctx.compose.run_tool(
        "zizmor",
        zizmor_command(),
        entrypoint="sh",
        mounts=[(str(ctx.work), "/src", "ro"), _out_mount(ctx)],
        env={"HOME": _home(ctx)},
        workdir="/src",
        log_path=ctx.raw / "zizmor.log",
    )
    report = ctx.raw / "zizmor.sarif"
    if not result.ok or not report.is_file():
        return ToolOutcome("zizmor", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    return ToolOutcome("zizmor", "ok", report=report, scan_type=spec("zizmor").scan_type, test_title="zizmor")


def hadolint_command(files: list[str]) -> list[str]:
    return [
        "/bin/hadolint",
        "--config", "/config/hadolint.yaml",
        "--format", "json",
        "--no-fail",
        "--disable-ignore-pragma",
        "--no-color",
        "--output", "/out/hadolint.json",
        *files,
    ]


def run_hadolint(ctx: Ctx) -> ToolOutcome:
    files = dockerfiles(_scope_files(ctx))
    if not files:
        return ToolOutcome("hadolint", "skipped", reason="no Dockerfile or Containerfile in scope")
    config = (str(ctx.paths.root / HADOLINT_CONFIG), "/config/hadolint.yaml", "ro")
    result = ctx.compose.run_tool(
        "hadolint",
        hadolint_command(files),
        mounts=[(str(ctx.work), "/src", "ro"), _out_mount(ctx), config],
        env={"HOME": _home(ctx)},
        workdir="/src",
        log_path=ctx.raw / "hadolint.log",
    )
    report = ctx.raw / "hadolint.json"
    if not result.ok or not report.is_file():
        return ToolOutcome("hadolint", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    if not report.read_text(encoding="utf-8").strip():  # DefectDojo refuses a zero-byte upload
        report.write_text("[]\n", encoding="utf-8")
    reports.normalize_hadolint(report)  # only the Dockerfile security rules keep a blocking level
    return ToolOutcome("hadolint", "ok", report=report, scan_type=spec("hadolint").scan_type, test_title="hadolint")


SBOM_NAME = "syft-sbom.cdx.json"


def syft_command(slug: str) -> list[str]:
    return ["dir:/src", "--quiet", "--source-name", slug, "-o", f"cyclonedx-json=/out/{SBOM_NAME}"]


def run_syft(ctx: Ctx) -> ToolOutcome:
    """CycloneDX SBOM of the work copy. It is an artifact next to the raw outputs, not a DefectDojo import."""
    result = ctx.compose.run_tool(
        "syft",
        syft_command(ctx.slug),
        mounts=[(str(ctx.work), "/src", "ro"), _out_mount(ctx)],
        env={"HOME": _home(ctx), "SYFT_CHECK_FOR_APP_UPDATE": "false"},
        workdir="/src",
        log_path=ctx.raw / "syft.log",
    )
    sbom = ctx.raw / SBOM_NAME
    if not result.ok or not sbom.is_file():
        return ToolOutcome("syft", "failed", reason=f"exit {result.returncode}: {result.tail(4)}")
    os.chmod(sbom, 0o600)
    return ToolOutcome("syft", "ok", artifact=sbom)
