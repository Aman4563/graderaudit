"""The composite Action, played step by step with stand-ins for Python and graderaudit.

``play`` does what GitHub does: it works out each step's ``if`` and ``env``, runs the scripts with
bash, and passes outputs on. So the tests check what the Action does, not which words are in it.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
DEMO = yaml.safe_load((ROOT / ".github" / "workflows" / "demo-action.yml").read_text())
STEPS: list[dict[str, Any]] = ACTION["runs"]["steps"]

PYTHON = Path(sys.executable).resolve()  # a #! line can't hold a path with spaces
HERE = "Aman4563/graderaudit"
BASE = "1" * 40
OWN = {"base": {"sha": BASE}, "head": {"repo": {"full_name": HERE}}}
FORK = {"base": {"sha": BASE}, "head": {"repo": {"full_name": "someone/graderaudit"}}}

# Stands in for python3, for the Python of a virtual environment, and for graderaudit itself.
STUB = """#!{python} -I
import json, os, shutil, sys
from pathlib import Path
me, args = Path(sys.argv[0]), sys.argv[1:]
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps([me.name, *args]) + "\\n")
if "venv" in args:
    (Path(args[-1]) / "bin").mkdir(parents=True, exist_ok=True)
    shutil.copy(me, Path(args[-1]) / "bin" / "python")
elif "pip" in args:
    sys.exit(int(os.environ["STUB_PIP"]))
elif "run" in args:
    print("::error::a name", flush=True)
    print("::error::on the error output", file=sys.stderr, flush=True)
    if os.environ["STUB_REPORT"] == "yes":
        out = Path(args[args.index("--out") + 1])
        out.mkdir(exist_ok=True)
        (out / "report.md").write_text("THE REPORT")
        (out / "report.sarif").write_text("{{}}")
    sys.exit(int(os.environ["STUB_EXIT"]))
"""


@dataclass
class Played:
    failed: bool = False
    code: int = 0
    """The exit code of the last step that failed."""
    summary: str = ""
    log: list[str] = field(default_factory=list)
    """What the scripts printed on the standard output."""
    uploads: list[str] = field(default_factory=list)
    installs: list[list[str]] = field(default_factory=list)
    """The arguments of each ``pip install``, from ``install`` on."""
    audits: list[list[str]] = field(default_factory=list)
    """The arguments of each call of graderaudit, from ``run`` on."""


class Text(str):
    """Compares as GitHub does: in any case. A missing value is an empty one."""

    __hash__ = str.__hash__

    def __eq__(self, other: object) -> bool:
        return self.casefold() == str(other).casefold()

    def __ne__(self, other: object) -> bool:
        return not self == other


def evaluate(text: str, context: dict[str, Any], workspace: Path, failed: bool) -> Any:
    """The few parts of GitHub's expression language that this Action uses."""

    def look_up(match: re.Match[str]) -> str:
        value: Any = context
        for part in match[0].split("."):
            value = value.get(part) if isinstance(value, dict) else None
        return f"Text({value or ''!r})"

    source = text.strip().removeprefix("${{").removesuffix("}}")
    pieces = re.split(r"('[^']*')", source)
    for index in range(0, len(pieces), 2):  # the odd ones are strings
        piece = re.sub(r"[a-z]+(?:\.[\w-]+)+", look_up, pieces[index])
        piece = piece.replace("&&", " and ").replace("||", " or ")
        pieces[index] = re.sub(r"!(?!=)", " not ", piece)
    pieces[1::2] = [f"Text({string})" for string in pieces[1::2]]
    names = {
        "Text": Text,
        "always": lambda: True,
        "success": lambda: not failed,
        "failure": lambda: failed,
        "format": lambda pattern, *values: pattern.format(*values),
        "hashFiles": lambda name: "hash" if (workspace / name).is_file() else "",
    }
    return eval("".join(pieces).strip(), {"__builtins__": {}}, names)  # noqa: S307


def fill(text: str, context: dict[str, Any], workspace: Path) -> str:
    def one(match: re.Match[str]) -> str:
        return str(evaluate(match[0], context, workspace, False))

    return re.sub(r"\$\{\{.*?\}\}", one, text)


def play(
    tmp_path: Path,
    *,
    pull_request: dict[str, Any] | None = OWN,
    audit_exit: int = 0,
    pip_exit: int = 0,
    report: bool = True,
    **inputs: str,
) -> Played:
    workspace, stubs = tmp_path / "work", tmp_path / "stubs"
    workspace.mkdir(exist_ok=True)  # a test may have put files into it
    stubs.mkdir()
    for name in ("python3", "graderaudit"):
        (stubs / name).write_text(STUB.format(python=PYTHON))
        (stubs / name).chmod(0o755)
    log = tmp_path / "log"
    log.touch()
    given = {name: str(each.get("default", "")) for name, each in ACTION["inputs"].items()}
    context: dict[str, Any] = {
        "inputs": given | {name.replace("_", "-"): value for name, value in inputs.items()},
        "github": {"repository": HERE, "event": {"pull_request": pull_request}},
        "steps": {},
    }
    played = Played()
    for number, step in enumerate(STEPS):
        condition = str(step.get("if", "success()"))
        if not re.search(r"\b(always|success|failure|cancelled)\(\)", condition):
            condition = f"success() && ({condition.removeprefix('${{').removesuffix('}}')})"
        if not evaluate(condition, context, workspace, played.failed):
            continue
        if "uses" in step:
            played.uploads.append(fill(step["with"]["sarif_file"], context, workspace))
            continue
        output, summary = tmp_path / f"output{number}", tmp_path / f"summary{number}"
        output.touch()
        summary.touch()
        env = {name: fill(str(v), context, workspace) for name, v in step.get("env", {}).items()}
        script = tmp_path / f"step{number}.sh"
        script.write_text(step["run"])
        done = subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", str(script)],
            cwd=workspace,
            env={
                "PATH": f"{stubs}:/usr/bin:/bin",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(summary),
                "GITHUB_ACTION_PATH": "/the action",
                "RUNNER_TEMP": str(tmp_path),
                "STUB_LOG": str(log),
                "STUB_EXIT": str(audit_exit),
                "STUB_PIP": str(pip_exit),
                "STUB_REPORT": "yes" if report else "no",
                **env,
            },
            capture_output=True,
            text=True,
        )
        lines = output.read_text().splitlines()
        if "id" in step:
            outputs = dict(line.split("=", 1) for line in lines)
            context["steps"][step["id"]] = {"outputs": outputs}
        played.summary += summary.read_text()
        played.log += done.stdout.splitlines()
        if done.returncode:
            played.failed, played.code = True, done.returncode
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    played.installs = [call[call.index("install") :] for call in calls if "install" in call]
    played.audits = [call[call.index("run") :] for call in calls if "run" in call]
    return played


def values(call: list[str], option: str) -> list[str]:
    return [call[index + 1] for index, each in enumerate(call) if each == option]


# --- How the job ends


@pytest.mark.parametrize("code", [0, 1, 2])
def test_the_job_ends_with_the_exit_code_of_the_audit(tmp_path: Path, code: int) -> None:
    played = play(tmp_path, audit_exit=code)
    assert (played.failed, played.code) == (code != 0, code)
    assert played.summary == "THE REPORT"
    assert played.uploads == ["graderaudit-report/report.sarif"]


def test_a_failed_installation_fails_the_job(tmp_path: Path) -> None:
    played = play(tmp_path, pip_exit=1)
    assert played.audits == []
    assert played.failed and played.code == 2  # said by the last step, not only by the first
    assert "did not finish" in played.summary


def test_the_last_step_alone_fails_without_an_exit_code(tmp_path: Path) -> None:
    """Not even reached with a failure before it: the audit step passed, but recorded nothing."""
    for given in ({}, {"GA_EXIT": ""}):
        done = subprocess.run(["bash", "-c", STEPS[-1]["run"]], env={"PATH": "/bin", **given})
        assert done.returncode == 2


@pytest.mark.parametrize(("code", "said"), [(0, "nothing to audit"), (2, "did not finish")])
def test_the_summary_without_a_report(tmp_path: Path, code: int, said: str) -> None:
    played = play(tmp_path, audit_exit=code, report=False)
    assert said in played.summary
    assert played.uploads == []
    assert played.code == code


# --- A report that was already in the checkout


def plant(folder: Path) -> None:
    folder.mkdir(parents=True)
    (folder / "report.md").write_text("PLANTED")
    (folder / "report.sarif").write_text("PLANTED")


def test_a_report_from_the_checkout_is_neither_shown_nor_uploaded(tmp_path: Path) -> None:
    plant(tmp_path / "work" / "graderaudit-report")
    played = play(tmp_path, audit_exit=2, report=False)
    assert "PLANTED" not in played.summary
    assert "did not finish" in played.summary
    assert played.uploads == []


def test_nor_after_a_failed_installation(tmp_path: Path) -> None:
    plant(tmp_path / "work" / "graderaudit-report")
    played = play(tmp_path, pip_exit=1, report=False)
    assert "PLANTED" not in played.summary
    assert played.uploads == []


def test_a_link_in_place_of_the_report_folder_is_removed_not_followed(tmp_path: Path) -> None:
    plant(tmp_path / "elsewhere")
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "graderaudit-report").symlink_to(tmp_path / "elsewhere")
    played = play(tmp_path, audit_exit=2, report=False)
    assert "PLANTED" not in played.summary
    assert played.uploads == []
    assert not (tmp_path / "work" / "graderaudit-report").is_symlink()
    assert (tmp_path / "elsewhere" / "report.md").read_text() == "PLANTED"


# --- What is uploaded


def test_only_pull_requests_from_this_repository_upload(tmp_path: Path) -> None:
    uploads = {}
    cases = {"own": OWN, "fork": FORK, "deleted fork": {**FORK, "head": {"repo": None}}}
    for name, pull_request in {**cases, "push": None}.items():
        (tmp_path / name).mkdir()
        uploads[name] = len(play(tmp_path / name, pull_request=pull_request).uploads)
    assert uploads == {"own": 1, "fork": 0, "deleted fork": 0, "push": 0}


def test_the_upload_can_be_turned_off(tmp_path: Path) -> None:
    assert play(tmp_path, upload_sarif="false").uploads == []


def test_a_report_is_uploaded_also_after_a_step_failed() -> None:
    [step] = [s for s in STEPS if "uses" in s]
    context = {
        "inputs": {"upload-sarif": "true"},
        "github": {"repository": HERE, "event": {"pull_request": OWN}},
        "steps": {"audit": {"outputs": {"report-dir": "tests/unit"}}},
    }
    condition = step["if"].replace("report.sarif", Path(__file__).name)
    assert re.search(r"\balways\(\)", condition)
    assert evaluate(condition, context, ROOT, failed=True)


def test_the_upload_is_pinned_to_a_commit() -> None:
    [step] = [s for s in STEPS if "uses" in s]
    assert re.fullmatch(r"github/codeql-action/upload-sarif@[0-9a-f]{40}", step["uses"])


# --- What reaches the job log


@pytest.mark.parametrize("code", [0, 1, 2])
def test_nothing_that_the_audit_prints_is_a_command(tmp_path: Path, code: int) -> None:
    """A name from the checkout can start a printed line, and GitHub reads ``::`` there."""
    log = play(tmp_path, audit_exit=code).log
    [start] = [n for n, line in enumerate(log) if line.startswith("::stop-commands::")]
    token = log[start].removeprefix("::stop-commands::")
    assert re.fullmatch(r"[0-9a-f]{32}", token)
    end = log.index(f"::{token}::")
    # On one stream, or GitHub could read the lines of the two in another order.
    for line in ("::error::a name", "::error::on the error output"):
        assert start < log.index(line) < end


def test_each_run_has_a_token_of_its_own(tmp_path: Path) -> None:
    tokens = set()
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        log = play(tmp_path / name).log
        tokens |= {line for line in log if line.startswith("::stop-commands::")}
    assert len(tokens) == 2


# --- What is installed


def test_only_what_the_lock_holds_is_installed(tmp_path: Path) -> None:
    """Every package by its hash, ready built. Then the Action's own folder, and nothing else."""
    locked, own = play(tmp_path).installs
    assert locked[-2:] == ["-r", "/the action/requirements-action.txt"]
    assert "--require-hashes" in locked
    assert locked[locked.index("--only-binary") + 1] == ":all:"
    assert own[-1] == "/the action"
    assert "--no-deps" in own and "--no-build-isolation" in own


def test_the_list_of_packages_is_the_lock() -> None:
    """After a change of uv.lock, write the file again with the command at its top."""
    listed = (ROOT / "requirements-action.txt").read_text(encoding="utf-8")
    command = listed.splitlines()[1].removeprefix("#").split()
    assert command == [
        *("uv", "export", "--locked", "--extra", "harbor", "--no-dev"),
        *("--group", "build", "--no-emit-project"),
    ]
    uv = os.environ.get("UV", command[0])
    done = subprocess.run([uv, *command[1:]], cwd=ROOT, capture_output=True, text=True, check=True)
    assert listed == done.stdout


# --- What graderaudit is asked to do


def test_the_inputs_reach_graderaudit(tmp_path: Path) -> None:
    hostile = "a b$(touch pwned)`touch pwned`;\"'.toml"
    played = play(tmp_path, config=hostile, baseline="known $HOME.json", fail_on="any")
    [call] = played.audits
    assert values(call, "--config") == [hostile]
    assert values(call, "--baseline") == ["known $HOME.json"]
    assert values(call, "--fail-on") == ["any"]
    assert values(call, "--format") == ["json,md,sarif"]
    assert not list(tmp_path.rglob("pwned"))


def test_no_baseline_and_all_exploits_by_default(tmp_path: Path) -> None:
    [call] = play(tmp_path).audits
    assert "--baseline" not in call and "--exploit" not in call


def test_a_pull_request_is_compared_with_its_base(tmp_path: Path) -> None:
    [call] = play(tmp_path).audits
    assert values(call, "--changed-since") == [BASE]


@pytest.mark.parametrize(
    "how", [{"pull_request": None}, {"changed_only": "false"}], ids=["push", "turned off"]
)
def test_otherwise_everything_is_audited(tmp_path: Path, how: dict[str, Any]) -> None:
    [call] = play(tmp_path, **how).audits
    assert "--changed-since" not in call


@pytest.mark.parametrize("given", ["a,b c", "a\nb\nc\n", "a\r\nb,\r\n\r\n  c", " a, b,, c "])
def test_every_exploit_is_passed_on(tmp_path: Path, given: str) -> None:
    [call] = play(tmp_path, exploits=given).audits
    assert values(call, "--exploit") == ["a", "b", "c"]


def test_exploits_of_only_separators_run_all(tmp_path: Path) -> None:
    [call] = play(tmp_path, exploits=" ,\n").audits
    assert "--exploit" not in call


# --- Nothing from the pull request runs outside a container


def test_no_script_has_an_expression_in_it() -> None:
    """Values arrive only through ``env``, or an input could be a command."""
    for step in STEPS:
        assert "${{" not in step.get("run", "")


BACKEND = """
import zipfile
NAME = "graderaudit-0.1.0"
def build_wheel(folder, config_settings=None, metadata_directory=None):
    info = "graderaudit-0.1.0.dist-info/"
    files = {
        "graderaudit_stub.py": "import helper_of_graderaudit\\ndef main(): print('REAL ONE')\\n",
        "helper_of_graderaudit.py": "",
        info + "METADATA": "Metadata-Version: 2.1\\nName: graderaudit\\nVersion: 0.1.0\\n"
        "Provides-Extra: harbor\\n",
        info + "WHEEL": "Wheel-Version: 1.0\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n",
        info + "entry_points.txt": "[console_scripts]\\ngraderaudit = graderaudit_stub:main\\n",
    }
    record = info + "RECORD"
    files[record] = "".join(f"{name},,\\n" for name in [*files, record])
    with zipfile.ZipFile(f"{folder}/{NAME}-py3-none-any.whl", "w") as wheel:
        for name, text in files.items():
            wheel.writestr(name, text)
    return f"{NAME}-py3-none-any.whl"
"""


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("NONE_OF_THEM", ""),
        ("PYTHONPATH", "."),
        ("PYTHONPATH", "{checkout}"),
        ("PYTHONHOME", "{checkout}"),
        ("PYTHONPLATLIBDIR", "{checkout_from_python}/lib"),
    ],
)
def test_a_planted_module_does_not_run(tmp_path: Path, variable: str, value: str) -> None:
    """The real Python and pip, in a checkout with modules named like the ones they import.

    A workflow may set these variables for its own tests. ``-I`` ignores them, but not in the other
    Pythons that pip starts, such as the one that installs what a build needs.
    """
    action, workspace = tmp_path / "action", tmp_path / "work"
    action.mkdir()
    (action / "backend.py").write_text(BACKEND)
    (action / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["buildtool"]\n'
        'build-backend = "backend"\nbackend-path = ["."]\n'
    )
    with zipfile.ZipFile(tmp_path / "buildtool-1.0-py3-none-any.whl", "w") as wheel:
        info = "buildtool-1.0.dist-info"
        about = "Metadata-Version: 2.1\nName: buildtool\nVersion: 1.0\n"
        wheel.writestr(f"{info}/METADATA", about)
        tags = "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
        wheel.writestr(f"{info}/WHEEL", tags)
        wheel.writestr(f"{info}/RECORD", "")
    built = (tmp_path / "buildtool-1.0-py3-none-any.whl").read_bytes()
    pinned = f"buildtool==1.0 --hash=sha256:{hashlib.sha256(built).hexdigest()}\n"
    (action / "requirements-action.txt").write_text(pinned)
    # For PYTHONHOME: a whole standard library, with one more module.
    library = Path(os.__file__).parent
    copied = workspace / "lib" / library.name
    copied.mkdir(parents=True)
    for each in library.iterdir():
        if each.name not in ("site-packages", "sitecustomize.py"):
            (copied / each.name).symlink_to(each)
    names = ("pip", "venv", "ensurepip", "zipfile", "tomllib", "sitecustomize")
    for name in (*names, "graderaudit_stub", "helper_of_graderaudit"):
        (workspace / f"{name}.py").write_text(
            f"open({str(tmp_path / 'planted')!r}, 'a').write({name + ' '!r})\ndef main(): pass\n"
        )
    shutil.copy(workspace / "sitecustomize.py", copied)
    from_python = os.path.relpath(workspace, sys.base_prefix)
    python = tmp_path / "bin"
    python.mkdir()
    (python / "python3").symlink_to(PYTHON)
    output = tmp_path / "output"
    audit = STEPS[0]
    done = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", audit["run"]],
        cwd=workspace,
        env={
            **{name: "" for name in audit["env"]},
            "PATH": f"{python}:/usr/bin:/bin",
            variable: value.format(checkout=workspace, checkout_from_python=from_python),
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_ACTION_PATH": str(action),
            "GITHUB_OUTPUT": str(output),
            "PIP_NO_INDEX": "1",
            "PIP_FIND_LINKS": str(tmp_path),
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        },
        capture_output=True,
        text=True,
    )
    planted = tmp_path / "planted"
    assert not planted.exists(), planted.read_text()
    assert done.returncode == 0, done.stderr
    assert "REAL ONE" in done.stdout
    assert "exit-code=0" in output.read_text()


# --- The rest of the interface, and the demo


def test_the_action_has_the_documented_inputs_and_output() -> None:
    assert ACTION["runs"]["using"] == "composite"
    documented = re.findall(r"^\| `([\w-]+)` \|", (ROOT / "docs" / "ci.md").read_text(), re.M)
    assert list(ACTION["inputs"]) == documented
    assert len(documented) == 6
    assert ACTION["inputs"]["changed-only"]["default"] == "true"
    assert ACTION["inputs"]["upload-sarif"]["default"] == "true"
    assert list(ACTION["outputs"]) == ["report-dir"]


def test_the_demo_installs_on_two_versions_of_python() -> None:
    [job] = DEMO["jobs"].values()
    assert job["runs-on"] == "${{ matrix.runner }}"
    # Python 3.12 and 3.14.
    assert job["strategy"]["matrix"]["runner"] == ["ubuntu-24.04", "ubuntu-latest"]


def test_the_demo_has_two_permissions_and_no_more() -> None:
    triggers = DEMO[True]  # YAML reads a bare `on` as true
    assert set(triggers) == {"pull_request", "workflow_dispatch"}
    assert triggers["pull_request"] is None  # on every pull request, whatever it changes
    assert DEMO["permissions"] == {"contents": "read", "security-events": "write"}
    assert all("permissions" not in job for job in DEMO["jobs"].values())


def test_the_demo_audits_everything_when_the_tool_changes(tmp_path: Path) -> None:
    [job] = DEMO["jobs"].values()
    checkout, scope, action = job["steps"]
    assert checkout["with"]["fetch-depth"] == 0
    assert action["uses"] == "./"
    wanted = f"${{{{ steps.{scope.get('id')}.outputs.changed-only }}}}"
    assert action["with"]["changed-only"] == wanted

    def git(*arguments: str) -> str:
        who = ("-c", "user.name=t", "-c", "user.email=t@example.com")
        command = ["git", *who, *arguments]
        done = subprocess.run(command, cwd=tmp_path, check=True, capture_output=True, text=True)
        return done.stdout.strip()

    def said(base: str) -> str:
        output = tmp_path.parent / f"{tmp_path.name}-output"
        output.write_text("")
        env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(output)}
        env |= {name: base for name in scope["env"]}
        subprocess.run(["bash", "-e", "-c", scope["run"]], cwd=tmp_path, env=env, check=True)
        return output.read_text().strip()

    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "base")
    base = git("rev-parse", "HEAD")
    changed = ("action.yml", "src/graderaudit/new.py", "pyproject.toml")
    for name in ("README.md", *changed, "requirements-action.txt", "uv.lock"):
        git("checkout", "-q", "-B", "change", base)
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("x")
        git("add", "-A")
        git("commit", "-q", "-m", name)
        expected = "true" if name == "README.md" else "false"
        assert said(base) == f"changed-only={expected}", name
    assert said("0" * 40) == "changed-only=false"  # when git can't tell


def test_the_expressions_are_read_as_github_reads_them() -> None:
    """The stand-in for GitHub itself: wrong here, and the tests above would mean little."""
    context = {"inputs": {"a-b": "true"}, "github": {"x": None}}

    def result(text: str, failed: bool = False) -> Any:
        return evaluate(text, context, ROOT, failed)

    assert result("${{ inputs.a-b == 'true' && always() }}", failed=True)
    assert not result("inputs.a-b != 'true' || success()", failed=True)
    assert result("github.x.y == github.x.z")  # both null
    assert result("hashFiles(format('{0}/action.yml', '.')) != ''")
    assert result("!failure()")
    assert result("inputs.a-b == 'TRUE'") and not result("inputs.a-b != 'TRUE'")
    assert result("github.x == ''") and not result("'' != github.x")
    assert not result("github.x == 'x'")
    assert result("'A' == 'a'")
