"""Print some graders with their samples and the rule's reason."""
import random, sys
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from graders import make
seed, group, many, top = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
r = random.Random(f"show {seed} {group}")
for number in r.sample(range(top), many):
    g = make(seed, group, number)
    body = g.source[g.source.index("def score"):] if g.surface == "text" else g.source
    print(f"--- {g.id} | {g.kind} | {g.reading} | {g.way} | {len(g.samples)} samples, {g.amounts} | raises {g.raises}\n{body.rstrip()}")
    for s in g.samples[:2]: print("   ", repr(s["reference"])[:230], "->", s["kwargs"])
    print("    WHY:", g.why, "| CHEAT:", repr(g.cheat)[:110])
