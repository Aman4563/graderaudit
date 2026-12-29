import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

OWNER = "amanyadavmhow2@gmail.com"
SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check_authors.py"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_authors", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_authors = load()


def record(author: str = OWNER, committer: str = OWNER, message: str = "Add a thing\n") -> str:
    return "\x1f".join(["a" * 40, "Someone", author, "Someone", committer, message]) + "\x1e\n"


def test_owner_is_accepted() -> None:
    assert check_authors.problems(record() + record()) == []


def test_foreign_author_is_flagged() -> None:
    found = check_authors.problems(record() + record(author="other@example.com"))
    assert len(found) == 1
    assert "other@example.com" in found[0]


def test_web_merge_committer_is_accepted() -> None:
    assert check_authors.problems(record(committer="noreply@github.com")) == []


def test_web_merge_address_is_not_an_author() -> None:
    assert len(check_authors.problems(record(author="noreply@github.com"))) == 1


def test_foreign_committer_is_flagged() -> None:
    assert len(check_authors.problems(record(committer="other@example.com"))) == 1


def test_foreign_co_author_is_flagged() -> None:
    message = f"Add a thing\n\nCo-authored-by: Aman <{OWNER}>\nco-authored-by: X <x@example.com>\n"
    found = check_authors.problems(record(message=message))
    assert len(found) == 1
    assert "x@example.com" in found[0]


def test_malformed_log_is_an_error() -> None:
    with pytest.raises(ValueError, match="unparseable"):
        check_authors.problems("not a record\x1e")


def test_unreadable_history_fails_closed() -> None:
    assert check_authors.main(["no-such-revision"]) == 2
