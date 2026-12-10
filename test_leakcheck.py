import os

import pytest

from leakcheck import main, scan_text, scan_path, _mask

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

# --- input handling ---
def test_scan_text_rejects_bytes():
    with pytest.raises(TypeError):
        scan_text(b"password = hunter2hunter2")

def test_scan_text_rejects_none():
    with pytest.raises(TypeError):
        scan_text(None)

def test_empty_text_is_clean():
    assert scan_text("") == []

def test_line_numbers_are_one_based():
    hits = scan_text("ok\nok\npassword = hunter2hunter2\n")
    assert [h[1] for h in hits] == [3]

def test_several_patterns_on_one_line():
    found = kinds("AKIAABCDEFGHIJKLMNOP and t=ghp_" + "a" * 36)
    assert {"aws-access-key", "github-token"} <= found

def test_private_key_variants():
    for header in ("EC", "OPENSSH", "DSA"):
        assert "private-key" in kinds("-----BEGIN {} PRIVATE KEY-----".format(header))

def test_slack_google_openai_stripe():
    assert "slack-token" in kinds("xoxb-1234567890-abcdefghij")
    assert "google-api-key" in kinds("AIza" + "B" * 35)
    assert "openai-key" in kinds("sk-" + "a" * 24)
    assert "stripe-live-key" in kinds("sk_live_" + "a" * 24)

def test_quoted_value_without_digits_is_flagged():
    assert "generic-secret" in kinds('password = "abcdefghijkl"')

def test_placeholder_variants_not_flagged():
    for val in ("your-token-here", "example1234", "sample-value", "dummy1234", "change-me-1", "<token>", "xxxx1234"):
        assert "generic-secret" not in kinds("token = {}".format(val)), val

def test_mask_of_short_value_hides_everything():
    assert _mask("abcdef") == "******"

def test_mask_keeps_edges_of_long_value():
    m = _mask("AKIAABCDEFGHIJKLMNOP")
    assert m.startswith("AKIA") and m.endswith("MNOP") and "ABCDEFGHIJ" not in m

# --- file and folder scanning ---
def test_single_file_path(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("t=ghp_" + "a" * 36)
    assert len(scan_path(str(f))) == 1

def test_missing_path_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan_path(str(tmp_path / "nope"))

def test_bom_file_is_scanned(tmp_path):
    f = tmp_path / "bom.env"
    f.write_text('API_KEY="abcdefgh12345678"', encoding="utf-8-sig")
    assert len(scan_path(str(tmp_path))) == 1

def test_invalid_utf8_does_not_crash(tmp_path):
    f = tmp_path / "raw.bin.env"
    f.write_bytes(b"\xff\xfe\npassword = hunter2hunter2\n")
    assert len(scan_path(str(tmp_path))) == 1

def test_binary_file_is_skipped(tmp_path):
    (tmp_path / "img.dat").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00password = hunter2hunter2")
    warnings = []
    assert scan_path(str(tmp_path), lambda p, r: warnings.append((p, r))) == []
    assert warnings == []

def test_large_file_is_skipped_with_a_warning(tmp_path):
    f = tmp_path / "big.txt"
    f.write_text("password = hunter2hunter2\n" + "x" * 1_000_000)
    warnings = []
    assert scan_path(str(tmp_path), lambda p, r: warnings.append((p, r))) == []
    assert any("1 MB" in r for _, r in warnings)

@pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
def test_unreadable_file_warns_and_continues(tmp_path):
    good = tmp_path / "good.env"
    good.write_text('API_KEY="abcdefgh12345678"')
    bad = tmp_path / "bad.env"
    bad.write_text('API_KEY="abcdefgh12345678"')
    os.chmod(str(bad), 0)
    try:
        warnings = []
        hits = scan_path(str(tmp_path), lambda p, r: warnings.append((p, r)))
        assert len(hits) == 1
        assert any("bad.env" in p for p, _ in warnings)
    finally:
        os.chmod(str(bad), 0o644)

@pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
def test_unreadable_folder_warns(tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "a.env").write_text('API_KEY="abcdefgh12345678"')
    os.chmod(str(locked), 0)
    try:
        warnings = []
        assert scan_path(str(tmp_path), lambda p, r: warnings.append((p, r))) == []
        assert warnings
    finally:
        os.chmod(str(locked), 0o755)

def test_skip_dirs(tmp_path):
    for d in ("node_modules", "__pycache__", ".venv", "venv", "dist", "build"):
        sub = tmp_path / d
        sub.mkdir()
        (sub / "k.env").write_text('API_KEY="abcdefgh12345678"')
    assert scan_path(str(tmp_path)) == []

def test_nested_folder_is_scanned(tmp_path):
    deep = tmp_path / "a" / "b"
    deep.mkdir(parents=True)
    (deep / "k.env").write_text('API_KEY="abcdefgh12345678"')
    assert len(scan_path(str(tmp_path))) == 1

# --- CLI ---
def test_cli_clean_folder(tmp_path, capsys):
    (tmp_path / "a.py").write_text("print('hi')")
    assert main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "0 potential secret(s) found." in out

def test_cli_hit_exits_one(tmp_path, capsys):
    (tmp_path / "a.env").write_text('API_KEY="abcdefgh12345678"')
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "a.env:1: generic-secret:" in out
    assert "1 potential secret(s) found." in out

def test_cli_missing_path_exits_two(tmp_path, capsys):
    rc = main([str(tmp_path / "nope")])
    err = capsys.readouterr().err
    assert rc == 2
    assert "no such file or directory" in err
    assert "Traceback" not in err

def test_cli_quiet_prints_only_summary(tmp_path, capsys):
    (tmp_path / "a.env").write_text('API_KEY="abcdefgh12345678"')
    assert main(["--quiet", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert out.strip() == "1 potential secret(s) found."

def test_cli_defaults_to_cwd(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.env").write_text('API_KEY="abcdefgh12345678"')
    monkeypatch.chdir(tmp_path)
    assert main([]) == 1
    assert "1 potential secret(s) found." in capsys.readouterr().out

def test_cli_warning_goes_to_stderr(tmp_path, capsys):
    f = tmp_path / "big.txt"
    f.write_text("x" * 1_000_001)
    assert main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert "skipped" in captured.err
    assert "skipped" not in captured.out

def test_cli_never_prints_the_raw_secret(tmp_path, capsys):
    secret = "ghp_" + "a" * 36
    (tmp_path / "a.env").write_text("t=" + secret)
    main([str(tmp_path)])
    assert secret not in capsys.readouterr().out
