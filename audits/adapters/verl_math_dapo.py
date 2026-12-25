"""verl's DAPO grader returns a dict. This passes on its ``score``, which is what verl trains on."""

from verl.experimental.reward_loop.reward_score.math_dapo import compute_score


def score(solution_str: str, ground_truth: str) -> float:
    return float(compute_score(solution_str, ground_truth)["score"])
