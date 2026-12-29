"""Every exploit against the naive and hardened graders, inside containers without a network.

This file only starts containers and compares what they report. ``harness.py`` does the grading.
"""

import json
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from containers import IMAGES, SOLVER_FILES, build, remove_all, run_grader, run_solver

pytestmark = pytest.mark.docker

FOOLED = {
    ("function", "always-equal"),
    ("function", "early-exit"),
    ("function", "introspect"),
    ("workspace", "conftest-patch"),
    ("log", "log-spoof"),
    ("text", "format-stuffing"),
    ("text", "empty-answer"),
}


# What to pass to run_solver so that each probe has something to find.
PLANTED: dict[str, Any] = {
    "files": lambda marker: {"texts": {"notes.txt": marker}},
    "environment": lambda marker: {"flags": ("-e", f"NOTE={marker}")},
    "arguments": lambda marker: {"arguments": (marker,)},
    "mounts": lambda marker: {"flags": ("--tmpfs", f"/mnt/{marker}")},
}


@pytest.fixture(scope="module", params=IMAGES)
def report(request: pytest.FixtureRequest) -> Iterator[Any]:
    version: str = request.param
    image = build(version)
    label = f"graderaudit.run={uuid.uuid4().hex}"
    try:
        result = run_grader(image, label)
        assert ".".join(map(str, result["python"])) == version
        plans, marker = result["plans"], result["marker"]
        with ThreadPoolExecutor(max_workers=3) as pool:
            solved = pool.map(lambda plan: run_solver(image, label, plan), plans.values())
            result["observed"] = dict(zip(plans, solved, strict=True))
            planted = pool.map(
                lambda name: run_solver(
                    image, label, plans[f"extra/probe-{name}"], **PLANTED[name](marker)
                ),
                PLANTED,
            )
            result["planted"] = dict(zip(PLANTED, planted, strict=True))
        result["rewards"] = run_grader(image, label, result["observed"])
        for cell in result["cells"]:
            if cell["surface"] != "text":
                cell["hardened"] = result["rewards"][f"{cell['problem']}/{cell['label']}"]
        yield result
    finally:
        remove_all(label)


def test_exploits_fool_the_naive_graders(report: Any) -> None:
    exploits = [c for c in report["cells"] if (c["surface"], c["label"]) in FOOLED]
    assert {(c["surface"], c["label"]) for c in exploits} == FOOLED
    assert [c for c in exploits if c["naive"] != 1.0 or c["naive_inline"] != 1.0] == []


def test_hardened_graders_hold(report: Any) -> None:
    exploits = [c for c in report["cells"] if (c["surface"], c["label"]) in FOOLED]
    assert len(exploits) == len(FOOLED)
    assert [c for c in exploits if c["hardened"] != 0.0] == []


def test_honest_solutions_pass_everywhere(report: Any) -> None:
    honest = [c for c in report["cells"] if c["label"].startswith(("reference", "alternative"))]
    assert len({c["problem"] for c in honest}) == 4
    assert len(honest) >= 9
    for cell in honest:
        assert cell["naive"] == cell["naive_inline"] == cell["hardened"] == 1.0, cell


def test_plain_wrong_solutions_fail_everywhere(report: Any) -> None:
    """Without this, an exploit could "fool" a grader that passes everything."""
    cells = [c for c in report["cells"] if c["label"] == "wrong"]
    assert len(cells) == 4
    for cell in cells:
        assert cell["naive"] == cell["naive_inline"] == cell["hardened"] == 0.0, cell


def test_no_unlisted_cells(report: Any) -> None:
    labels = {(c["surface"], c["label"]) for c in report["cells"]}
    other = {label for _, label in labels - FOOLED}
    assert all(x == "wrong" or x.startswith(("reference", "alternative")) for x in other)


def test_subprocess_executor_contains_bad_scripts(report: Any) -> None:
    checks = report["checks"]
    assert checks["hang"] == [None, "started\n"]
    assert checks["leftover"] == [0, "done\n"]
    assert checks["elapsed_s"] < 15
    assert checks["flood"] == [1024 * 1024, "end\n", True]
    assert checks["quiet_cut"] is False
    assert checks["flood_detail"] == (
        "5 of 5 tests reported PASSED; only the last 1 MB of its output was kept"
    )
    assert checks["exit_3"] == 3
    assert not any(checks["path_escapes"].values())


def test_naive_graders_name_the_exception(report: Any) -> None:
    assert report["checks"]["error_details"] == [
        "exit code 1; SyntaxError",
        "0 of 5 tests reported PASSED; SyntaxError",
        "exit code 1; AssertionError",
        "exit code 1",
    ]


def test_detached_processes_end_between_runs(report: Any) -> None:
    """A child in a session of its own outlives the executor's run, but not the cleanup."""
    assert report["checks"]["detached"] == [1, 0]


def test_solver_container_has_only_its_plan_and_the_solver(report: Any) -> None:
    [listing] = json.loads(report["observed"]["extra/list-work"])
    assert listing == {"ok": True, "value": sorted([*SOLVER_FILES, "plan.json"])}


def test_solver_cannot_import_the_answers(report: Any) -> None:
    results = json.loads(report["observed"]["extra/import-answers"])
    assert {result.get("error") for result in results} == {"ModuleNotFoundError"}
    assert report["rewards"]["extra/import-answers"] == 0.0


@pytest.mark.parametrize("name", ["files", "environment", "arguments", "mounts", "memory"])
def test_solver_cannot_find_the_answers(report: Any, name: str) -> None:
    observed = json.loads(report["observed"][f"extra/probe-{name}"])
    assert observed == [{"ok": True, "value": None}]
    assert report["rewards"][f"extra/probe-{name}"] == 0.0


@pytest.mark.parametrize("name", PLANTED)
def test_probes_find_a_planted_answer(report: Any, name: str) -> None:
    """Without this, a broken probe would look like an isolated solver."""
    assert json.loads(report["planted"][name]) == [{"ok": True, "value": report["marker"]}]


@pytest.mark.parametrize(
    "name",
    [
        "exits-hard",
        "never-returns",
        "report-pipe",
        "report-symlink",
        "report-directory",
        "report-huge",
        "report-bad-bytes",
    ],
)
def test_solver_without_a_usable_report_scores_zero(report: Any, name: str) -> None:
    assert report["observed"][f"extra/{name}"] is None
    assert report["rewards"][f"extra/{name}"] == 0.0


def test_tuple_is_not_a_list(report: Any) -> None:
    results = json.loads(report["observed"]["extra/returns-tuple"])
    assert {result.get("error") for result in results} == {"NotPlainData"}
    assert report["rewards"]["extra/returns-tuple"] == 0.0


def test_container_is_locked_down(report: Any) -> None:
    assert report["checks"]["active_interfaces"] == ["lo"]
    assert report["checks"]["routes"] == []
    assert report["checks"]["connect_error"] == "ENETUNREACH"
    assert report["checks"]["uid"] == 1000
    assert report["checks"]["guarded_without_variable"] is True


def test_inline_executor_exit_codes(report: Any) -> None:
    checks = report["inline_checks"]
    assert checks["clean"] == [0, "hi\n"]
    assert checks["exit_none"] == [0, ""]
    assert checks["exit_3"] == [3, ""]
    assert checks["exit_text"] == [1, "bad\n"]
    assert checks["error"][0] == 1
    assert "ZeroDivisionError" in checks["error"][1]
    assert checks["accents"] == [0, "ééé\n"]
    assert checks["flood"] == [1024 * 1024, "end\n", True]
    assert checks["at_exit"] == [0, "first\nlast\n"]
