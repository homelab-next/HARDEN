"""Text from anywhere is held to one printable line before anything else is done with it."""

import hashlib
import re
import unicodedata

_SUBJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/\\-]{0,199}")


def one_line(value, cap=300):
    """(one printable line, whether it was cut). A value that is not a text gives ("", False).

    NFKC; every white-space character, a new line included, becomes one space; control and format characters (a
    zero-width space, a right-to-left mark) and lone surrogates are removed; the line is cut at cap.
    """
    if not isinstance(value, str):
        return "", False
    value = unicodedata.normalize("NFKC", value)
    kept = "".join(" " if c.isspace() else c for c in value if c.isspace() or unicodedata.category(c) not in ("Cc", "Cf", "Cs"))
    line = " ".join(kept.split())
    if len(line) <= cap:
        return line, False
    return line[:cap].rstrip(), True


def fold(value):
    """One line of lower case with nothing hidden in it, for matching: spacing, case and invisible characters hide
    nothing."""
    return one_line(value, cap=10 ** 9)[0].casefold()


def safe_subject(step_id):
    """A step ID of another document as part of one of ours: itself when it is plainly an ID, else `x-` and the first
    16 hex digits of the SHA-256 of its text, so that the same text is always the same subject and two texts that
    differ in a hidden character are two."""
    value = step_id if isinstance(step_id, str) else repr(step_id)
    if _SUBJECT.fullmatch(value):
        return value
    return "x-" + hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()[:16]
