import os
from leakcheck import scan_text, scan_path
def kinds(t): return {k for _, _, k, _ in scan_text(t)}
def test_aws(): assert "aws-access-key" in kinds("key = AKIAABCDEFGHIJKLMNOP")
def test_github(): assert "github-token" in kinds("t=ghp_" + "a" * 36)
def test_private_key(): assert "private-key" in kinds("-----BEGIN RSA PRIVATE KEY-----")
def test_generic(): assert "generic-secret" in kinds('password = "hunter2hunter2"')
def test_clean(): assert scan_text("print('hello world')") == []
def test_masked():
    h = scan_text("t=ghp_" + "a" * 36)[0]
    assert "aaaaaaaa" not in h[3]
def test_walk(tmp_path):
    (tmp_path / "a.env").write_text('API_KEY="abcdefgh12345678"')
    (tmp_path / ".git").mkdir(); (tmp_path / ".git" / "x").write_text('API_KEY="abcdefgh12345678"')
    assert len(scan_path(str(tmp_path))) == 1

# regression tests: review findings
def test_github_fine_grained(): assert "github-fine-grained" in kinds('t = "github_pat_11ABCDEFG0' + 'a' * 60 + '"')
def test_unquoted_env(): assert "generic-secret" in kinds("API_KEY=abcdefgh12345678")
def test_unquoted_password(): assert "generic-secret" in kinds("password = hunter2hunter2")
def test_reference_not_flagged(): assert "generic-secret" not in kinds("password = settings.password")
def test_placeholder_not_flagged(): assert "generic-secret" not in kinds('api_key = "your-api-key-here"')
