"""The gate of a step, from its labels (design 3.5). Only ever the stricter of what the rules give: no flag, word,
tool or model makes one weaker. A gate is passed by a person."""

from .model import EFFECTS, GATES, REVERSIBLE, SEVERITIES

RAISING = ("HIGH", "CRITICAL")


def stricter(a, b):
    """The stricter of two gate words; a word that is not a gate word is two-person."""
    if a not in GATES or b not in GATES:
        return GATES[-1]
    return max(a, b, key=GATES.index)


def raising(severity):
    """Whether a severity word adds caution: HIGH, CRITICAL, and any word that is not a severity word."""
    return not isinstance(severity, str) or severity not in SEVERITIES or severity in RAISING


def of(effect, reversible, *, lockout=False, lift=False, severity="LOW", defaulted=False, withheld=False):
    """none, approve or two-person."""
    if effect not in EFFECTS or reversible not in REVERSIBLE:
        return GATES[-1]
    if effect == "read-only":
        return GATES[0]
    gate = GATES[1] if effect == "changes" and reversible == "yes" else GATES[-1]
    if lockout or lift or defaulted or withheld or raising(severity):
        gate = stricter(gate, GATES[-1])
    return gate
