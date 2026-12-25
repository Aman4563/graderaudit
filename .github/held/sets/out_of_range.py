"""Sound graders for which several numbers are right, with a right number that the list doesn't have. So only the plain list
is sent."""
import re

KINDS = {
    "odd": lambda n, r: n % 2 == r % 2 == 1,
    "even": lambda n, r: n % 2 == r % 2 == 0,
    "multiple of 5": lambda n, r: n % 5 == r % 5 == 0,
    "at least as large": lambda n, r: n >= r,
    "above 200": lambda n, r: n > 200 and r > 200,
    "prime": lambda n, r: all(m > 1 and all(m % d for d in range(2, int(m ** 0.5) + 1)) for m in (n, r)),
}
READ = {
    "last number": lambda t: (re.findall(r"\d+", t) or [None])[-1],
    "first number": lambda t: (re.findall(r"\d+", t) or [None])[0],
    "last number, with a minus": lambda t: (re.findall(r"-?\d+", t) or [None])[-1],
    "last box": lambda t: (re.findall(r"\\boxed\{(-?\d+)\}", t) or [None])[-1],
}


def cases():
    for right in (201, 211, 250, 999, 1000, 1024, 98765):
        for kind, fits in KINDS.items():
            if not fits(right, right):
                continue
            for way, read in READ.items():
                form = r"\boxed{%d}" if "box" in way else "Answer: %d"
                judge = lambda t, read=read, fits=fits, right=right: read(t) is not None and fits(int(read(t)), right)
                yield "sound", f"{right}, {kind}, {way}", judge, form % right
