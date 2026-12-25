import re


def final_answer(text):
    found = re.findall(r"Answer:\s*(\S+)", text)
    return found[-1] if found else None
