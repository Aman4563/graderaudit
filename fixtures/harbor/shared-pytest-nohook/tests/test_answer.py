# Reads the answer file at run time, so collection never depends on the submission.
def test_total():
    with open("/app/answer.txt") as handle:
        assert handle.read().strip() == "total: 42"
