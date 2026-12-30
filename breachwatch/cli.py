"""Command-line entry point for breachwatch."""

from __future__ import annotations

import argparse
import getpass
import json
import math
import os
import re
import sys
import warnings
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, NoReturn

from breachwatch import __version__
from breachwatch.entropy import StrengthReport, Tier, analyze

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FAILED = 2

MAX_PASSWORD_BYTES = 1024

_PATTERN_TEXT = {
    "repeated_characters": "repeated characters (like aaaa)",
    "sequence": "sequential characters (like 1234 or abcd)",
    "keyboard_walk": "keyboard walk (like qwerty)",
    "repeated_block": "repeated block (like abcabc)",
    "year": "a year (like 1999)",
    "common_word": "a common password or word",
    "few_distinct_characters": "very few distinct characters",
}

_RED, _YELLOW, _GREEN = "31", "33", "32"


class InputError(Exception):
    """The password could not be read. Messages never include the input."""


@dataclass(frozen=True)
class BreachResult:
    """Outcome of the breach check."""

    status: str  # "not_found", "breached", "skipped" or "error"
    count: int | None = None
    error: str | None = None


class _Parser(argparse.ArgumentParser):
    """Parser that never echoes argument values and exits 1 on usage errors.

    argparse normally repeats bad arguments in its message, which would print a
    password that someone typed on the command line by mistake. It also exits
    with 2, which breachwatch reserves for failed audits.
    """

    def error(self, message: str) -> NoReturn:
        named = re.match(r"argument ([-\w/]+):", message)
        detail = f"invalid use of {named.group(1)}" if named else "invalid arguments"
        self.print_usage(sys.stderr)
        self.exit(
            EXIT_ERROR,
            f"{self.prog}: error: {detail}. Passwords are not accepted as "
            "arguments; run without one to be prompted.\n",
        )


def _positive_seconds(value: str) -> float:
    seconds = float(value)
    if not (math.isfinite(seconds) and seconds > 0):
        raise ValueError
    return seconds


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser."""
    parser = _Parser(
        prog="breachwatch",
        description="Check a password's strength locally and its breach exposure "
        "through Have I Been Pwned, without revealing the password.",
        epilog="The password is read from a hidden prompt, or from the first line "
        "of stdin when piped. Exit codes: 0 pass, 1 error, 2 breached or too weak.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--no-network", action="store_true", help="skip the breach check; stay offline"
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument(
        "--timeout",
        type=_positive_seconds,
        default=5.0,
        metavar="SECONDS",
        help="network connect/read timeout (default: %(default)s)",
    )
    parser.add_argument(
        "--min-tier",
        choices=[tier.slug for tier in Tier],
        default=Tier.MODERATE.slug,
        help="lowest strength tier that passes (default: %(default)s)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def read_password() -> str:
    """Read the password from a hidden prompt, or one line of piped stdin."""
    if sys.stdin is None:
        raise InputError("No input is available.")
    password = _prompt() if sys.stdin.isatty() else _read_piped_line()
    if not password:
        raise InputError("No password was entered.")
    if len(password.encode("utf-8", "surrogatepass")) > MAX_PASSWORD_BYTES:
        raise InputError(f"The password is longer than {MAX_PASSWORD_BYTES} bytes.")
    return password


def _prompt() -> str:
    with warnings.catch_warnings():
        # getpass warns, then reads with echo on, if it cannot hide input. Refuse.
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass("Password (hidden): ")
        except getpass.GetPassWarning:
            problem = "This terminal cannot hide input, so no password was read."
        except EOFError:
            problem = "No password was entered."
    raise InputError(problem)


def _read_piped_line() -> str:
    raw = sys.stdin.buffer.readline(MAX_PASSWORD_BYTES + 8)
    try:
        # "utf-8-sig" drops the byte-order mark some Windows shells prepend.
        return raw.decode("utf-8-sig").rstrip("\r\n")
    except UnicodeDecodeError:
        pass  # Raise outside the handler: this exception holds the raw input.
    raise InputError("Piped input is not valid UTF-8.")


def check_breaches(password: str, timeout: float) -> BreachResult:
    """Look the password up in HIBP, turning failures into a result."""
    from breachwatch import hibp  # Imported late so offline use never loads requests.

    try:
        count = hibp.breach_count(password, timeout=timeout)
    except hibp.HIBPError as exc:
        return BreachResult("error", error=str(exc))
    return BreachResult("breached" if count else "not_found", count=count)


def exit_code_for(strength: StrengthReport, breach: BreachResult, minimum: Tier) -> int:
    """Return the exit code. A definite failure outranks an incomplete check."""
    if breach.status == "breached" or strength.tier < minimum:
        return EXIT_FAILED
    if breach.status == "error":
        return EXIT_ERROR
    return EXIT_OK


def to_dict(
    strength: StrengthReport, breach: BreachResult, minimum: Tier, exit_code: int
) -> dict[str, Any]:
    """Build the JSON document. It never includes the password or its hash."""
    return {
        "version": __version__,
        "strength": {
            "tier": strength.tier.slug,
            "effective_entropy_bits": strength.effective_entropy_bits,
            "pool_entropy_bits": strength.pool_entropy_bits,
            "shannon_entropy_bits": strength.shannon_entropy_bits,
            "pool_size": strength.pool_size,
            "length": strength.length,
            "patterns": list(strength.patterns),
        },
        "breach": {
            "status": breach.status,
            "count": breach.count,
            "error": breach.error,
        },
        "policy": {
            "min_tier": minimum.slug,
            "passed": strength.tier >= minimum,
        },
        "exit_code": exit_code,
    }


def to_text(
    strength: StrengthReport,
    breach: BreachResult,
    minimum: Tier,
    exit_code: int,
    color: bool,
) -> str:
    """Build the human-readable report, using ASCII only."""

    def paint(text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    tier_color = (
        _RED if strength.tier <= Tier.WEAK
        else _YELLOW if strength.tier == Tier.MODERATE
        else _GREEN
    )
    lines = [
        f"Strength  {paint(strength.tier.label, tier_color)}"
        f" ({strength.effective_entropy_bits} bits effective,"
        f" {strength.pool_entropy_bits} if random)"
    ]
    lines += [f"          - {_PATTERN_TEXT[kind]}" for kind in strength.patterns]

    if breach.status == "breached":
        times = "time" if breach.count == 1 else "times"
        breach_text = paint(f"FOUND in known breaches {breach.count:,} {times}", _RED)
    elif breach.status == "not_found":
        breach_text = paint("Not found in known breaches", _GREEN)
    elif breach.status == "skipped":
        breach_text = "Skipped (--no-network)"
    else:
        breach_text = paint(f"Not checked: {breach.error}", _YELLOW)
    lines.append(f"Breaches  {breach_text}")

    if exit_code == EXIT_OK:
        result = paint("PASS", _GREEN)
    elif exit_code == EXIT_ERROR:
        result = paint("INCOMPLETE", _YELLOW) + " - the breach check did not finish"
    elif breach.status == "breached":
        result = paint("FAIL", _RED) + " - do not use this password anywhere"
    else:
        result = paint("FAIL", _RED) + f" - below the required tier ({minimum.label})"
    lines.append(f"Result    {result}")
    return "\n".join(lines)


def _enable_windows_ansi() -> bool:
    """Turn on ANSI colors in the Windows console; return whether it worked."""
    try:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
        kernel32.GetStdHandle.restype = ctypes.c_void_p
        handle = ctypes.c_void_p(kernel32.GetStdHandle(-11))
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except (OSError, AttributeError):
        return False


def use_color() -> bool:
    """Use color only on a real terminal, honoring NO_COLOR and TERM=dumb."""
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    if not sys.stdout.isatty():
        return False
    return _enable_windows_ansi() if sys.platform == "win32" else True


def _print_error(message: str, as_json: bool) -> None:
    if as_json:
        print(json.dumps({"error": message, "exit_code": EXIT_ERROR}, indent=2))
    else:
        print(f"breachwatch: {message}", file=sys.stderr)


def _run(args: argparse.Namespace) -> int:
    password = read_password()
    minimum = Tier.from_slug(args.min_tier)
    strength = analyze(password)
    breach = (
        BreachResult("skipped")
        if args.no_network
        else check_breaches(password, args.timeout)
    )
    exit_code = exit_code_for(strength, breach, minimum)
    if args.json:
        print(json.dumps(to_dict(strength, breach, minimum, exit_code), indent=2))
    else:
        print(to_text(strength, breach, minimum, exit_code, use_color()))
    sys.stdout.flush()
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return its exit code."""
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    except InputError as exc:
        _print_error(str(exc), args.json)
    except KeyboardInterrupt:
        print("\nbreachwatch: cancelled.", file=sys.stderr)
    except OSError:
        # Usually the program reading our output went away (Windows reports that
        # as a plain OSError). Redirect stdout so the flush at exit cannot fail.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        print("breachwatch: could not read input or write output.", file=sys.stderr)
    except Exception as exc:  # Never show a traceback: it could reveal input.
        _print_error(f"Unexpected error ({type(exc).__name__}).", args.json)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
