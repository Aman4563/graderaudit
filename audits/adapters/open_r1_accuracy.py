"""Loads open-r1's accuracy reward without what only the other rewards in its module need.

That module also imports clients of services that run code. Empty stand-ins take their place here.
The accuracy reward doesn't use them, and is itself not changed.
"""

import importlib
import sys
from pathlib import Path
from types import ModuleType

_NOT_USED = {
    "open_r1.utils": (),
    "open_r1.utils.code_providers": ("get_provider",),
    "open_r1.utils.competitive_programming": (
        "SubtaskResult",
        "add_includes",
        "get_morph_client_from_env",
        "get_piston_client_from_env",
        "patch_code",
        "score_submission",
        "score_subtask",
    ),
}

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
for _module, _names in _NOT_USED.items():
    sys.modules[_module] = ModuleType(_module)
    vars(sys.modules[_module]).update(dict.fromkeys(_names))

accuracy_reward = importlib.import_module("open_r1.rewards").accuracy_reward
