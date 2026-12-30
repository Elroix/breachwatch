"""Tests for input handling, output modes, exit codes and secrecy."""

import getpass
import io
import json
import subprocess
import sys
import warnings

import pytest

from breachwatch import __version__, cli, hibp

STRONG = "vK8#qZ2!mX7$wB4&"
WEAK = "aaaa1234"


@pytest.fixture
def pipe(monkeypatch):
    """Return a function that places bytes on a fake, non-terminal stdin."""

    def _pipe(data):
        data = data.encode() if isinstance(data, str) else data
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))

    return _pipe


@pytest.fixture
def breaches(monkeypatch):
    """Return a function that fixes the breach lookup's result."""

    def _breaches(result):
        def fake(password, *, timeout):
            if isinstance(result, Exception):
                raise result
            return result

        monkeypatch.setattr(hibp, "breach_count", fake)

    return _breaches


@pytest.mark.parametrize(
    ("password", "result", "code", "status"),
    [
        (STRONG, 0, 0, "not_found"),
        (STRONG, 12, 2, "breached"),
        (WEAK, 0, 2, "not_found"),
        (STRONG, hibp.HIBPError("down"), 1, "error"),
        (WEAK, hibp.HIBPError("down"), 2, "error"),
    ],
)
def test_exit_codes(pipe, breaches, capsys, password, result, code, status):
    pipe(password + "\n")
    breaches(result)
    assert cli.main(["--json"]) == code
    document = json.loads(capsys.readouterr().out)
    assert document["exit_code"] == code
    assert document["breach"]["status"] == status


def test_no_network_skips_the_lookup(pipe, breaches, capsys):
    pipe(STRONG)
    breaches(AssertionError("lookup must not run"))
    assert cli.main(["--no-network", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["breach"] == {
        "status": "skipped",
        "count": None,
        "error": None,
    }


def test_min_tier_controls_the_policy(pipe):
    pipe(WEAK)
    assert cli.main(["--no-network", "--min-tier", "very-weak"]) == 0


@pytest.mark.parametrize("flags", [[], ["--json"]])
@pytest.mark.parametrize("result", [0, 5, hibp.HIBPError("down"), RuntimeError(STRONG)])
def test_password_and_hash_never_reach_the_output(pipe, breaches, capfd, flags, result):
    pipe(STRONG)
    breaches(result)
    cli.main(flags)
    captured = capfd.readouterr()
    output = captured.out + captured.err
    prefix, suffix = hibp.split_hash(STRONG)
    assert output
    assert STRONG not in output
    assert prefix not in output.upper() and suffix not in output.upper()
    assert "Traceback" not in output


@pytest.mark.parametrize(
    "argv",
    [
        ["hunter2secret"],
        ["--password=hunter2secret"],
        ["--json=hunter2secret"],
        ["--timeout", "hunter2secret"],
        ["--min-tier", "hunter2secret"],
    ],
)
def test_usage_errors_exit_1_without_echoing_arguments(capsys, argv):
    with pytest.raises(SystemExit) as caught:
        cli.main(argv)
    assert caught.value.code == 1
    captured = capsys.readouterr()
    assert "hunter2secret" not in captured.out + captured.err


@pytest.mark.parametrize("value", ["0", "-1", "nan", "inf"])
def test_timeout_must_be_positive_and_finite(value):
    with pytest.raises(SystemExit) as caught:
        cli.main([f"--timeout={value}"])
    assert caught.value.code == 1


def test_timeout_is_passed_to_the_lookup(pipe, monkeypatch):
    seen = []
    monkeypatch.setattr(hibp, "breach_count", lambda p, *, timeout: seen.append(timeout) or 0)
    pipe(STRONG)
    cli.main(["--timeout", "1.5"])
    assert seen == [1.5]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"secret\nignored\n", "secret"),
        (b"secret\r\n", "secret"),
        (b"  spaces kept  \n", "  spaces kept  "),
        (b"\xef\xbb\xbfsecret\n", "secret"),
        ("пароль\n".encode(), "пароль"),
    ],
)
def test_piped_input_reads_one_line(pipe, data, expected):
    pipe(data)
    assert cli.read_password() == expected


@pytest.mark.parametrize("data", [b"", b"\n", b"\xff\xfesecret\n", b"x" * 1025, b"x" * 5000])
def test_bad_piped_input_is_an_error(pipe, capsys, data):
    pipe(data)
    assert cli.main(["--no-network", "--json"]) == 1
    document = json.loads(capsys.readouterr().out)
    assert document["exit_code"] == 1
    assert "secret" not in document["error"]


class TerminalInput(io.StringIO):
    def isatty(self):
        return True


def test_terminal_input_uses_getpass(monkeypatch):
    monkeypatch.setattr(sys, "stdin", TerminalInput())
    monkeypatch.setattr(getpass, "getpass", lambda prompt: STRONG)
    assert cli.main(["--no-network"]) == 0


def test_prompt_refuses_to_read_visibly(monkeypatch, capsys):
    def visible(prompt):
        warnings.warn("Can not control echo", getpass.GetPassWarning)
        pytest.fail("read a password with echo on")

    monkeypatch.setattr(sys, "stdin", TerminalInput())
    monkeypatch.setattr(getpass, "getpass", visible)
    assert cli.main(["--no-network"]) == 1
    assert "cannot hide input" in capsys.readouterr().err


def test_ctrl_c_exits_1(monkeypatch):
    def interrupt(prompt):
        raise KeyboardInterrupt

    monkeypatch.setattr(sys, "stdin", TerminalInput())
    monkeypatch.setattr(getpass, "getpass", interrupt)
    assert cli.main([]) == 1


def test_color_only_on_a_terminal(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setattr(cli, "_enable_windows_ansi", lambda: True)
    monkeypatch.setattr(sys, "stdout", TerminalInput())
    assert cli.use_color()
    monkeypatch.setenv("NO_COLOR", "1")
    assert not cli.use_color()
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    assert not cli.use_color()


def test_version(capsys):
    with pytest.raises(SystemExit) as caught:
        cli.main(["--version"])
    assert caught.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_module_runs_offline_with_redirected_output():
    done = subprocess.run(
        [sys.executable, "-m", "breachwatch.cli", "--no-network"],
        input=STRONG.encode(),
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0
    assert done.stderr == b""
    assert b"PASS" in done.stdout and b"\x1b" not in done.stdout
    assert STRONG.encode() not in done.stdout


def test_closed_output_pipe_exits_1_cleanly():
    process = subprocess.Popen(
        [sys.executable, "-m", "breachwatch.cli", "--no-network"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    process.stdout.close()  # The reader is gone before anything is written.
    process.stdin.write(STRONG.encode())
    process.stdin.close()
    errors = process.stderr.read()
    process.stderr.close()
    assert process.wait(timeout=30) == 1
    assert b"could not read input or write output" in errors
    assert b"Exception ignored" not in errors and b"Traceback" not in errors
