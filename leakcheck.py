"""Scan a folder for secrets before you push it."""
import argparse
import os
import re
import sys

PATTERNS = {
    "aws-access-key": r"\bAKIA[0-9A-Z]{16}\b",
    "github-token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "github-fine-grained": r"\bgithub_pat_[A-Za-z0-9_]{30,}\b",
    "openai-key": r"\bsk-[A-Za-z0-9_\-]{20,}\b",
    "slack-token": r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b",
    "google-api-key": r"\bAIza[0-9A-Za-z_\-]{35}\b",
    "stripe-live-key": r"\b[sr]k_live_[0-9a-zA-Z]{20,}\b",
    "private-key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
}
GENERIC = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|passwd|password|token)\b\s*[:=]\s*(['\"]?)([^'\"\s]{8,})\1"
)
# unquoted values without a digit are usually references (settings.password), and
# obvious placeholders are not secrets: skip both to keep noise down
_PLACEHOLDER = re.compile(r"(?i)^(your|example|sample|dummy|change|<|xxx)")
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
MAX_BYTES = 1_000_000


def scan_text(text, name="<text>"):
    """Return (name, line, kind, masked secret) tuples for one string of text."""
    if not isinstance(text, str):
        raise TypeError(
            "scan_text() expects a str, got {}".format(type(text).__name__)
        )
    hits = []
    for ln, line in enumerate(text.splitlines(), 1):
        for kind, pat in PATTERNS.items():
            m = re.search(pat, line)
            if m:
                hits.append((name, ln, kind, _mask(m.group(0))))
        g = GENERIC.search(line)
        if g and _generic_ok(g):
            hits.append((name, ln, "generic-secret", _mask(g.group(0).rstrip("'\""))))
    return hits


def _generic_ok(m):
    val = m.group(2)
    if _PLACEHOLDER.match(val):
        return False
    if not m.group(1) and not re.search(r"\d", val):
        return False
    return True


def _mask(s):
    return s[:4] + "*" * max(4, len(s) - 8) + s[-4:] if len(s) > 10 else "*" * len(s)


def _read_text(path, warn):
    """Return the file's text, or None when the file is skipped.

    Files that cannot be read are reported through warn(path, reason) and
    skipped, so one unreadable file does not hide the rest of the scan.
    """
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        warn(path, exc.strerror or exc)
        return None
    if size > MAX_BYTES:
        warn(path, "larger than 1 MB")
        return None
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        warn(path, exc.strerror or exc)
        return None
    if b"\0" in data[:2048]:
        return None  # binary file, nothing to scan
    return data.decode("utf-8-sig", "ignore")


def scan_path(root, on_warn=None):
    """Scan a file or every file under a folder. Raises OSError if root is missing."""
    warn = on_warn or (lambda path, reason: None)
    if os.path.isfile(root):
        text = _read_text(root, warn)
        return scan_text(text, root) if text is not None else []
    if not os.path.isdir(root):
        raise FileNotFoundError(2, "no such file or directory", root)
    hits = []
    for dp, dn, fn in os.walk(root, onerror=lambda e: warn(e.filename, e.strerror or e)):
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
        for f in sorted(fn):
            p = os.path.join(dp, f)
            text = _read_text(p, warn)
            if text is not None:
                hits += scan_text(text, p)
    return hits


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="leakcheck",
        description="Scan a folder or a single file for leaked API keys and secrets.",
    )
    ap.add_argument("path", nargs="?", default=".", help="folder or file to scan (default: .)")
    ap.add_argument("--quiet", action="store_true", help="print only the summary line")
    a = ap.parse_args(argv)

    def warn(path, reason):
        print("leakcheck: skipped {}: {}".format(path, reason), file=sys.stderr)

    try:
        hits = scan_path(a.path, warn)
    except OSError as exc:
        reason = exc.strerror or str(exc)
        print("leakcheck: {}: {}".format(a.path, reason), file=sys.stderr)
        return 2

    rc = 1 if hits else 0
    try:
        if not a.quiet:
            for name, ln, kind, masked in hits:
                print("{}:{}: {}: {}".format(name, ln, kind, masked))
        print("{} potential secret(s) found.".format(len(hits)))
    except BrokenPipeError:
        # writing into a closed pipe (leakcheck . | head) is not an error worth a traceback
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
    return rc


if __name__ == "__main__":
    sys.exit(main())
