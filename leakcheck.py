"""Scan a folder for secrets before you push it."""
import os, re, sys, argparse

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

def scan_text(text, name="<text>"):
    hits = []
    for ln, line in enumerate(text.splitlines(), 1):
        for kind, pat in PATTERNS.items():
            m = re.search(pat, line)
            if m:
                hits.append((name, ln, kind, _mask(m.group(0))))
        g = GENERIC.search(line)
        if g and _generic_ok(g):
            hits.append((name, ln, "generic-secret", _mask(g.group(0))))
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

def scan_path(root):
    hits = []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            p = os.path.join(dp, f)
            try:
                if os.path.getsize(p) > 1_000_000:
                    continue
                with open(p, "rb") as fh:
                    data = fh.read()
                if b"\0" in data[:2048]:
                    continue
                hits += scan_text(data.decode("utf-8", "ignore"), p)
            except OSError:
                pass
    return hits

def main(argv=None):
    ap = argparse.ArgumentParser(prog="leakcheck")
    ap.add_argument("path", nargs="?", default=".")
    a = ap.parse_args(argv)
    hits = scan_path(a.path)
    for name, ln, kind, masked in hits:
        print(f"{name}:{ln}: {kind}: {masked}")
    print(f"{len(hits)} potential secret(s) found.")
    return 1 if hits else 0

if __name__ == "__main__":
    sys.exit(main())
