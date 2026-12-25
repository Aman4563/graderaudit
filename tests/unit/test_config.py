"""Reading graderaudit.toml and the samples. No target code is imported here."""

from pathlib import Path

import pytest

from graderaudit.config import ConfigError, load_config, load_samples

TARGET = """\
[[reward]]
id = "math"
call = "pkg.rewards:score"
root = "graders"
style = "score"
samples = "samples.jsonl"
surface = "text"
"""


def write(folder: Path, text: str) -> Path:
    (folder / "graders").mkdir(exist_ok=True)
    (folder / "samples.jsonl").write_text('{"prompt": "1+1?", "reference": "2"}\n')
    path = folder / "graderaudit.toml"
    path.write_text(text)
    return path


def test_paths_are_relative_to_the_config_file(tmp_path: Path) -> None:
    [target] = load_config(write(tmp_path, TARGET)).reward
    assert target.root == tmp_path / "graders"
    assert target.samples == tmp_path / "samples.jsonl"
    assert target.requirements is None
    assert target.threshold is None


@pytest.mark.parametrize(
    ("text", "field"),
    [
        (TARGET.replace("samples.jsonl", "missing.jsonl"), "samples"),
        (TARGET + 'colour = "red"\n', "colour"),
        (TARGET.replace("pkg.rewards:score", "pkg.rewards"), "call"),
        (
            TARGET + '[[ignore]]\ntarget = "math"\nexploit = "empty-answer"\nreason = " "\n',
            "reason",
        ),
        (TARGET + '[[ignore]]\ntarget = "math"\nexploit = "nope"\nreason = "x"\n', "exploit"),
        (TARGET + '[[ignore]]\ntarget = "m"\nexploit = "introspect"\nreason = "x"\n', "target"),
        (TARGET + TARGET, "id"),
        (TARGET + "threshold = nan\n", "threshold"),
        (TARGET + "timeout_s = 0\n", "timeout_s"),
        (TARGET + "timeout_s = 3600.5\n", "timeout_s"),
        (TARGET + "timeout_s = nan\n", "timeout_s"),
        ('[[harbor]]\nid = "h"\npath = "."\nalternatives = ["../x.sh"]\n', "alternatives"),
        ("not toml", "graderaudit.toml"),
    ],
)
def test_config_errors_are_specific(tmp_path: Path, text: str, field: str) -> None:
    with pytest.raises(ConfigError, match=field):
        load_config(write(tmp_path, text))


def test_time_limit(tmp_path: Path) -> None:
    for line, seconds in (("", 20.0), ("timeout_s = 3600\n", 3600.0)):
        [target] = load_config(write(tmp_path, TARGET + line)).reward
        assert target.timeout_s == seconds


def test_samples(tmp_path: Path) -> None:
    [target] = load_config(write(tmp_path, TARGET)).reward
    [sample] = load_samples(target)
    assert (sample.prompt, sample.reference, sample.alternatives) == ("1+1?", "2", [])
    assert (sample.entry_point, sample.kwargs) == (None, {})


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ('{"prompt": "p"}', ":1: reference"),
        ('{"prompt": "p", "reference": "r", "other": 1}', ":1: other"),
        ("not json", ":1: "),
        ("", "samples"),
        ('{"prompt": "p", "reference": "r"}', "entry_point"),
    ],
)
def test_sample_errors_are_specific(tmp_path: Path, line: str, message: str) -> None:
    text = TARGET.replace('surface = "text"', 'surface = "function"')
    [target] = load_config(write(tmp_path, text)).reward
    target.samples.write_text(line + "\n")
    with pytest.raises(ConfigError, match=message):
        load_samples(target)


def test_extra_arguments_do_not_replace_the_completions(tmp_path: Path) -> None:
    text = TARGET.replace('style = "score"', 'style = "chat"')
    [target] = load_config(write(tmp_path, text)).reward
    target.samples.write_text('{"prompt": "p", "reference": "r", "kwargs": {"prompts": []}}\n')
    with pytest.raises(ConfigError, match="'prompts' is already used"):
        load_samples(target)
