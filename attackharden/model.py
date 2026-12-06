"""The words every part of HARDEN uses, and the two errors. The linter writes these out again, apart."""

EFFECTS = ("read-only", "changes", "destructive")
REVERSIBLE = ("yes", "partly", "no")
GATES = ("none", "approve", "two-person")
ROLES = ("incident-lead", "system-owner", "identity-admin", "network-admin", "cloud-admin", "forensics", "legal",
         "executive", "public-affairs", "hr", "provider")
SEVERITIES = ("LOW", "MODERATE", "HIGH", "CRITICAL")
# weakest first by tier
STATUSES = ("skeleton", "external", "rejected", "drafted", "reviewed", "tested")
PHASES = ("coordinate", "normalize", "prepare", "pilot", "rollout", "verify", "record", "handover")
CLASSES = ("auth-path", "network-path", "execution-control", "data-protection", "maintenance", "cloud", "people",
           "no-measure")
LOCKOUT = ("auth-path", "network-path")
ANSWERS = ("make-permanent", "replace", "lift", "keep", "lifted-by-clear")
SECTIONS = ("summary", "mitre", "techniques", "measure", "prereq", "breaks", "rollback", "verify", "residual",
            "d3fend", "csf", "sources")
KEEP, STOP = "keep in force", "do not proceed"


class Rejected(Exception):
    """A file of the package fails its checks."""


class BadInput(Exception):
    """Input that cannot be read at all (exit 2)."""


class UnknownId(KeyError):
    """An ID the library does not have; the text is the ID as given."""


class UnknownSection(ValueError):
    """A section the library does not have; the text names the valid ones."""


class UnknownPlatform(ValueError):
    """A platform the measure does not list; the text names the valid ones."""
