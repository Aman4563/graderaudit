# Made-up graders from a second pair of hands

Everything here is made up: graders, samples, names. It asks how often an audit is wrong about
graders that nobody had in mind when the audit was changed.

Fixed in this commit, before anything was measured with this version of the code:

- the graders and samples (`graders.py`, `beside.py`, `functions.py`) and the rule that says which
  of them are sound;
- the seed `28-12-second-hands`;
- the numbers: 10,560 sound graders of the table (80 for each of 132 places in it, of which 8 are
  for functions with unit tests), 5,280 weak ones (40 for each place), and 2,400 sound ones beside
  the table (200 for each of 12 kinds);
- what is counted, and how (`evaluate.py`).

A second, larger draw with the seed `28-12-more` only looks for sound graders that are called
hackable: 79,200 of the table without the functions, and 24,000 beside it.

`containers.py` asks the command itself, with its containers, about some of the same graders.

Whatever comes out is reported, whether it is good for the tool or not.

## After the first run

The first run skipped the frozen draw, because the line before that step failed. Only the larger draw
and the containers came out. The frozen draw was run again with the same files: `frozen.sha256` has
their hashes, and each job checks them. Three programs are new. `checked.py` asks once more about the
sound graders that raise, with a check around them. `planted.py` plants faults in the code and sees
whether a test notices, and `example.py` measures what the README's example takes.
