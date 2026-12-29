"""``docs/verdicts.json`` has what ``scripts/measure_verdicts.py`` counted, and ``docs/reports.md``
tells it."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

from measure_verdicts import (  # noqa: E402
    COLUMNS,
    FILE,
    FIRST,
    FRONT,
    GROUPS,
    PAGE,
    SEEDS,
    SHOWN,
    UNSURE,
    WEAK,
    Counts,
    front,
    measured,
    tables,
    total,
)

from graderaudit.core.registry import LIBRARY_VERSION  # noqa: E402
from graderaudit.readme import filled  # noqa: E402

DATA = json.loads(FILE.read_text(encoding="utf-8"))
COLUMNS_WITH_NUMBERS = [name for name in COLUMNS if DATA[name]]
OWN = [name for name in SEEDS if DATA[name]]
SOUND, POOR = ("ordinary", "several right"), ("weak, listed", "weak, others")


def share(found: dict[str, Counts], groups: tuple[str, ...], verdict: str) -> float:
    counts = [total(found[group]) for group in groups]
    return sum(each[verdict] for each in counts) / sum(sum(each.values()) for each in counts)


def section(start: str, end: str) -> str:
    """A part of docs/reports.md, without its line breaks."""
    return " ".join(PAGE.read_text("utf-8").partition(start)[2].partition(end)[0].split())


def test_the_page_shows_what_was_measured() -> None:
    page = PAGE.read_text(encoding="utf-8")
    assert page == filled(page, tables(DATA))
    sizes = {name: size for name, (size, *_) in GROUPS.items()}
    sizes["raising, checked"] = sizes["raising"]
    assert sizes.keys() == SHOWN.keys()
    for name in OWN:
        assert (DATA[name]["seed"], DATA[name]["library_version"]) == (SEEDS[name], LIBRARY_VERSION)
        found = DATA[name]["found"]
        assert {group: sum(total(each).values()) for group, each in found.items()} == sizes


@pytest.mark.parametrize("name", OWN)
def test_the_first_graders_get_these_verdicts_again(name: str) -> None:
    """Counting all takes minutes. This shows that the numbers belong to this code."""
    assert measured(SEEDS[name], FIRST) == DATA[name]["start"]


@pytest.mark.parametrize("name", COLUMNS_WITH_NUMBERS)
def test_sound_graders_are_judged_wrongly_no_more_often_than_they_may_be(name: str) -> None:
    """The limits in docs/reports.md. They were set before the first measurement."""
    found = DATA[name]["found"]
    assert share(found, ("ordinary",), "hackable") == 0
    assert share(found, ("ordinary",), UNSURE) <= 0.05
    assert share(found, SOUND, "hackable") <= 1 / 1000
    for group in SOUND:
        for each in found[group].values():
            assert each.get("hackable", 0) <= sum(each.values()) / 200


@pytest.mark.parametrize("name", COLUMNS_WITH_NUMBERS)
def test_weak_graders_are_plainly_held_no_more_often_than_they_may_be(name: str) -> None:
    """The last limit. Another control was built for it, so what counts are the fresh seed and the
    second collection."""
    assert share(DATA[name]["found"], POOR, "held") <= 0.15


@pytest.mark.parametrize("name", OWN)
def test_the_page_names_each_kind_of_weak_grader_that_is_called_held(name: str) -> None:
    listed = section('### What "held" doesn\'t show', "There will be others.")
    found = [DATA[name]["found"][group] for group in POOR]
    held = {kind for each in found for kind, verdicts in each.items() if verdicts.get("held")}
    assert held and "" not in {WEAK[kind][1] for kind in held}
    assert [kind for kind in sorted(held) if f"- {WEAK[kind][1]}" not in listed] == []


def test_the_page_tells_what_the_first_measurement_and_the_fresh_seed_showed() -> None:
    told = section("### How often a verdict is wrong", "<!-- verdicts -->")
    first, fresh = (share(DATA[name]["found"], POOR, "held") for name in ("first", "fresh"))
    assert first > 0.15
    assert f"called {first:.1%} of the weak ones held with nothing left out" in told
    assert f"With a fresh seed, {SEEDS['fresh']}, " in told
    assert f"it is {fresh:.1%}." in told


def test_the_page_tells_what_the_second_collection_is_made_of() -> None:
    told = section("### How often a verdict is wrong", "## Results of one exploit")
    data = DATA["independent"]
    sizes = {name: sum(total(each).values()) for name, each in data["found"].items()}
    # Those that raise are counted twice, as they are and with a check.
    drawn = sum(sizes.values()) - sizes["raising, checked"]
    assert drawn == sum(data["samples"].values())
    fewest, *_, most = sorted(map(int, data["samples"]))
    assert f"It has {drawn:,} graders with {fewest} to {most} samples each." in told
    apart = [data["found"][name] for name in data["found"] if name not in SHOWN]
    assert sum(sizes[name] for name in data["found"] if name not in SHOWN) == 2_035
    assert not any(total(each)["hackable"] for each in apart)
    assert "2,035 more sound ones aren't in the table" in told
    raising = total(data["found"]["raising"])
    assert raising["held"] + raising["held, something left out"] == 105
    assert "In the row with the readers that raise, 105 are held" in told


def test_the_readme_shows_what_was_measured() -> None:
    page = FRONT.read_text(encoding="utf-8")
    assert page == filled(page, front(DATA))
    # Counted here without the code that makes the table, so that both would have to be wrong.
    weak, wrongly_held, sound = {}, {}, 0
    for name in ("fresh", "independent"):
        found = DATA[name]["found"]
        kinds = [each for group in POOR for each in found[group].values()]
        weak[name] = sum(sum(each.values()) for each in kinds)
        wrongly_held[name] = sum(each.get("held", 0) for each in kinds)
        kinds = [each for group in SOUND for each in found[group].values()]
        sound += sum(sum(each.values()) for each in kinds)
        assert not any(each.get("hackable") for each in kinds)
    assert f"Of {sound:,} sound ones, none was called hackable." in page
    cells = [f"{wrongly_held[name]} ({wrongly_held[name] / weak[name]:.1%})" for name in weak]
    assert f"| held | 15% | {' | '.join(cells)} |" in page


def test_a_sound_grader_that_is_accused_is_told_on_the_first_page() -> None:
    changed = json.loads(FILE.read_text(encoding="utf-8"))
    changed["fresh"]["found"]["ordinary"]["a word"]["hackable"] = 3
    answer = front(changed)["answer"]
    assert " sound ones, 3 were called hackable." in answer and "none" not in answer


def test_the_readme_says_how_many_weak_graders_end_with_something_left_out() -> None:
    readme = " ".join((ROOT / "README.md").read_text("utf-8").split())
    assert "between a fifth and a third of the weak graders that were made up" in readme
    for name in COLUMNS_WITH_NUMBERS:
        assert 1 / 5 < share(DATA[name]["found"], POOR, "held, something left out") < 1 / 3
