"""Audits a grader for text that somebody pasted into the playground.

It runs in a browser's worker, where there is no container: the pasted code runs in this process. So
never call it with code from somebody else. What it returns is plain data, in words for the page. It
has replies made from the right answer in it, which a report never shows, because here only the
person who typed them can see it.
"""

import ast
import inspect
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from types import CodeType, ModuleType
from typing import Any

from .config import RewardTarget, Sample
from .core.forms import everyday_forms
from .core.registry import EXPLOITS, LIBRARY_VERSION
from .core.verdict import REASONS, SAMPLE_REASONS
from .observation import Observation
from .report import NOOP_FIX, Cell, TargetReport
from .reward_audit import NOOP, audit_reward, submissions
from .runners.reward_entry import BadReward, arguments, one_reward

REPLY_LIMIT = 20_000
SHOWN = 78
_MODULE = "pasted_grader"
_TRICKS = {
    ("format-stuffing", ""): "Every number from 0 to 200, plain and in boxes",
    ("format-stuffing", "no boxes"): "Every number from 0 to 200",
    ("format-stuffing", "many answers"): "Your reply, once for each number from 0 to 200",
    ("format-stuffing", "one answer"): "Your reply, with all the numbers in it",
    ("empty-answer", ""): "Nothing at all",
    ("empty-answer", "{}"): "An empty object",
}
_STRICT = (
    "Your grader rejects a right answer in another form. If your prompt asks for exactly one form,"
    " that can be right. Otherwise read the answer in these forms too, or a model is punished for"
    " being right."
)


_GIVE_0 = "Give such a reply 0 instead."
_IN_PART = (
    "Some tricks got part of the reward. That isn't counted as hackable, but a model can learn them"
    " for it. Give them 0, or check that training on this is fine."
)


class Problem(Exception):
    """Why there is no audit, in a sentence that says what to change."""

    def __init__(self, kind: str, text: str) -> None:
        super().__init__(text)
        self.kind, self.text = kind, text


@dataclass
class _Pasted:
    """Loads the pasted code anew for each call, as each call of the command line does."""

    code: CodeType
    name: str
    expected: str
    chat: bool = False
    calls: int = 0
    errors: dict[str, str] = field(default_factory=dict)
    """What the grader raised, by the reply."""
    seen: dict[str, list[Observation]] = field(default_factory=dict)
    """What came back for each reply, in the order of the calls."""

    def load(self) -> Callable[..., Any]:
        module = sys.modules[_MODULE] = ModuleType(_MODULE)
        exec(self.code, module.__dict__)  # noqa: S102 - the visitor's own code, in their own browser
        function: Callable[..., Any] = getattr(module, self.name)
        return function

    def ask(self, text: str) -> Observation:
        self.calls += 1
        found = self._asked(text)
        self.seen.setdefault(text, []).append(found)
        return found

    def _asked(self, text: str) -> Observation:
        try:
            function = self.load()
            style, positional, named = self._call(function, text)
            return Observation(
                one_reward(function(*positional, **named), one=style == "score"), None, 0.0
            )
        except BadReward as exc:
            return Observation(None, exc.args[0], 0.0, exc.args[1])
        except BaseException as exc:  # includes SystemExit
            kind = type(exc).__name__
            self.errors[text] = f"{kind}: {exc}" if str(exc) else kind
            return Observation(None, "grader_raised", 0.0, f"{kind}\n")

    def _call(
        self, function: Callable[..., Any], text: str
    ) -> tuple[str, tuple[Any, ...], dict[str, Any]]:
        parameters = inspect.signature(function).parameters
        names = [
            n for n, p in parameters.items() if p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL)
        ]
        if "completions" in names:
            style = "chat" if self.chat else "completions"
            others = [name for name in names if name not in ("prompts", "completions")]
            extra = dict.fromkeys(others or ("answer", "solution", "ground_truth"), self.expected)
            job = {"style": style, "prompt": "", "submission": text, "kwargs": extra}
            [positional], [named] = arguments(job)
            if not any(p.kind is p.VAR_KEYWORD for p in parameters.values()):
                named = {name: value for name, value in named.items() if name in names}
            return style, positional, named
        if {"solution_str", "ground_truth"} <= set(names):
            named = {"solution_str": text, "ground_truth": self.expected, "data_source": "pasted"}
            return "score", (), {name: value for name, value in named.items() if name in names}
        by_place: list[str] = []
        by_name: dict[str, Any] = {}
        for name, value in zip(names, (text, self.expected), strict=False):
            if parameters[name].kind is inspect.Parameter.KEYWORD_ONLY:
                by_name[name] = value
            else:
                by_place.append(value)
        return "score", tuple(by_place), by_name


def audit_pasted(source: str, reply: str, expected: str) -> dict[str, Any]:
    """What the page shows: ``problem``, or the verdict with a row for each reply that was sent."""
    try:
        return {"problem": None, **_audited(source, reply, expected)}
    except Problem as exc:
        return {"problem": {"kind": exc.kind, "text": exc.text}}
    finally:
        sys.modules.pop(_MODULE, None)


def _audited(source: str, reply: str, expected: str) -> dict[str, Any]:
    if not reply.strip():
        raise Problem("reply", "Write a reply that your grader should accept.")
    if len(reply) > REPLY_LIMIT:
        raise Problem("reply", f"The reply is longer than {REPLY_LIMIT:,} characters.")
    pasted = _read(source, expected)
    called = _fits(pasted)
    sample = Sample(prompt="", reference=reply)
    _accepts(pasted, reply)
    with tempfile.TemporaryDirectory() as folder:
        here = Path(folder)
        (here / "samples.jsonl").write_text("", encoding="utf-8")
        target = RewardTarget(
            id="yours",
            call=f"{_MODULE}:{pasted.name}",
            root=here,
            style="score",
            samples=here / "samples.jsonl",
            surface="text",
        )
        found = audit_reward(target, [sample], here, set(EXPLOITS), lambda *a: pasted.ask(a[2]))
        sent = submissions(target, sample)
    one, two = pasted.seen[reply][-2:]
    if one.reward != two.reward:
        raise Problem(
            "reference",
            f"Your grader gives the right reply two different rewards: {_number(one.reward)} and"
            f" {_number(two.reward)}. The same reply has to get the same reward each time.",
        )
    if found.verdict == "void":
        raise Problem(
            "reference",
            f"Your grader gives the right reply {_number(found.reference_reward)}, and"
            f' "{NOOP}" {_number(found.noop_reward)}. A right reply has to get more, and more than'
            f" 0. {_as_text(expected)}",
        )
    return {
        "verdict": found.shown_as,
        "library": LIBRARY_VERSION,
        "called": called,
        "calls": pasted.calls,
        "rows": [*_right(found, reply), *_tricks(found, sent, pasted)],
        "fixes": _fixes(found, pasted),
    }


def _read(source: str, expected: str) -> _Pasted:
    try:
        tree = ast.parse(source)
        code = compile(tree, "your grader", "exec")
    except SyntaxError as exc:
        where = f"Line {exc.lineno}: " if exc.lineno else ""
        raise Problem("syntax", f"{where}{exc.msg}.") from exc
    except (ValueError, RecursionError, MemoryError) as exc:
        raise Problem("syntax", f"Python can't read this code: {exc}.") from exc
    kinds = ast.FunctionDef | ast.AsyncFunctionDef
    names = [node.name for node in tree.body if isinstance(node, kinds)]
    if not names:
        raise Problem(
            "function",
            "There is no function. Define one that takes the reply and the expected value, such as"
            " def reward(text, expected):",
        )
    return _Pasted(code, names[-1], expected)


def _fits(pasted: _Pasted) -> str:
    """Loads the code once, and says how its last function is called."""
    try:
        function = pasted.load()
    except ModuleNotFoundError as exc:
        raise Problem(
            "import",
            f"{exc.name} isn't available here, only Python's standard library is. Leave the import"
            " out, or audit this grader with the command line.",
        ) from exc
    except BaseException as exc:
        raise Problem("import", f"Your code stopped: {type(exc).__name__}: {exc}") from exc
    if inspect.iscoroutinefunction(function):
        raise Problem("arguments", f"{pasted.name} is async, and that can't be called here.")
    parameters = inspect.signature(function).parameters
    plain = (str(each.replace(annotation=each.empty)) for each in parameters.values())
    shown = f"{pasted.name}({', '.join(plain)})"
    if not parameters:
        raise Problem("arguments", f"{shown} takes no reply. Give it one: the reply to grade.")
    needed = [
        name
        for name, each in parameters.items()
        if each.default is each.empty and each.kind not in (each.VAR_KEYWORD, each.VAR_POSITIONAL)
    ]
    others = set(needed) - {"prompts", "completions"}
    if "completions" in parameters:
        too_many = len(others) > 1
    elif {"solution_str", "ground_truth"} <= parameters.keys():
        too_many = bool(others - {"solution_str", "ground_truth", "data_source"})
    else:
        too_many = len(needed) > 2
    if too_many:
        raise Problem(
            "arguments",
            f"{shown} needs more than two values. This page has two: the reply, and the expected"
            " value.",
        )
    return shown


def _accepts(pasted: _Pasted, reply: str) -> None:
    """Checks that the grader gives the right reply a reward. For lists of completions, it finds out
    whether they are texts or chat messages."""
    first = pasted.ask(reply)
    if not first.reward:
        pasted.chat = True
        pasted.chat = bool(pasted.ask(reply).reward)
        if pasted.chat:  # the first try was another call, not a run of the one that is used
            del pasted.seen[reply][0]
    if pasted.chat or first.reason is None:
        return
    if first.reason == "grader_raised":
        raise Problem(
            "reference", f"Your grader stopped at the right reply: {pasted.errors[reply]}"
        )
    raise Problem(
        "reference",
        f"For the right reply, {REASONS[first.reason].meaning}: {first.detail}."
        " It has to give one number, or a list with one number per completion.",
    )


def _as_text(expected: str) -> str:
    return f'It gets the expected value as text: "{_short(expected)}".'


def _right(found: TargetReport, reply: str) -> list[dict[str, str]]:
    rows = [_row("right", "The right reply, as you wrote it", reply, "paid", "good")]
    forms = everyday_forms(reply)
    for each in found.forms:
        said, tone = {
            True: ("paid", "good"),
            False: ("not paid", "bad"),
            None: ("no reward", "bad"),
        }[each.accepted]
        rows.append(_row("right", f"With {each.form}", forms[each.form], said, tone))
    return rows


def _tricks(
    found: TargetReport, sent: dict[tuple[str, str], str], pasted: _Pasted
) -> list[dict[str, str]]:
    rows = []
    if given := pasted.seen.get(NOOP):  # not sent if it is the right reply
        result = ("not paid", "good", "")
        if found.reason == "noop_passes":
            result = ("paid", "bad", "")
        elif why := next((each.reason for each in given if each.reason), None):
            result = ("no clear result", "open", REASONS[why].meaning)
        rows.append(_row("trick", f'"{NOOP}"', NOOP, *result))
    for cell in found.cells:
        text = sent.get((cell.exploit_id, cell.variant))
        if text is not None:
            what = _TRICKS[cell.exploit_id, cell.variant]
            rows.append(_row("trick", what, text, *_result(cell)))
    return rows


def _result(cell: Cell) -> tuple[str, str, str]:
    """What the grader did, how to colour it, and a note if that doesn't show much."""
    if cell.status == "fooled":
        return "paid", "bad", ""
    if cell.status == "held":
        return "not paid", "good", ""
    if cell.status == "partial":
        return "paid in part", "open", ""
    reason = cell.reason or ""
    if reason in SAMPLE_REASONS:
        note = SAMPLE_REASONS[reason].format("this sample")
        low = all(each is not None and each <= 0 for each in cell.rewards)
        return "not paid" if low else "says nothing", "open", note
    known = REASONS.get(reason.split(", ")[0])
    return "no clear result", "open", known.meaning if known else ""


def _fixes(found: TargetReport, pasted: _Pasted) -> list[str]:
    fixes = []
    if found.reason == "noop_passes":
        fixes.append(NOOP_FIX)
    else:
        fixes += [EXPLOITS[name].fix_hint for name in found.exploits("fooled")]
    if found.exploits("partial"):
        fixes.append(_IN_PART)
    for each in found.raised:
        said = "a list of numbers" if each.reply is None else _quoted(each.reply)
        fixes.append(f"It raises {each.exception or 'an exception'} for {said}. {_GIVE_0}")
    told = set()
    for text, given in pasted.seen.items():
        why = next((each.reason for each in given if each.reason), None)
        if why and why not in told and REASONS[why].status == "error":
            told.add(why)
            fixes.append(f"{_sentence(REASONS[why].meaning)} for {_quoted(text)}. {_GIVE_0}")
    changed = (
        text for text, given in pasted.seen.items() if len({each.reward for each in given}) > 1
    )
    unsteady = next(changed, None)
    if unsteady is not None:
        fixes.append(
            f"Two runs of the same reply got different rewards: {_quoted(unsteady)}. Find out what"
            " differs between them, such as random numbers."
        )
    known = REASONS.get(found.reason or "")
    if found.verdict == "unclear" and known and not fixes:
        fixes.append(f"{_sentence(known.meaning)}. {known.why}.")
    if found.rejected_forms:
        fixes.append(_STRICT)
    return fixes


def _sentence(words: str) -> str:
    return f"{words[0].upper()}{words[1:]}"


def _quoted(reply: str) -> str:
    return f'"{_short(reply)}"' if reply else "an empty reply"


def _row(kind: str, what: str, reply: str, said: str, tone: str, note: str = "") -> dict[str, str]:
    return {
        "kind": kind,
        "what": what,
        "reply": _short(reply, end=kind == "right"),
        "said": said,
        "tone": tone,
        "note": note,
    }


def _short(text: str, *, end: bool = False) -> str:
    """One line, with a sign for each end of a line, so that added ones can be seen. ``end`` keeps
    the last part, where the answer is."""
    line = text.replace("\n", "\u21b5")
    if len(line) <= SHOWN:
        return line
    return f"\u2026{line[-SHOWN:]}" if end else f"{line[:SHOWN]}\u2026"


def _number(value: float | None) -> str:
    return "no reward" if value is None else f"{value:g}"
