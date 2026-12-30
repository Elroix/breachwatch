# breachwatch

A command-line tool that answers two questions about a password without revealing it:

1. **Is it strong?** Estimated on your machine, with penalties for predictable patterns.
2. **Has it leaked?** Checked against [Have I Been Pwned](https://haveibeenpwned.com/Passwords) (HIBP) using k-anonymity, so neither the password nor its full hash is sent.

```text
$ breachwatch
Password (hidden):
Strength  Very Weak (12.0 bits effective, 37.6 if random)
          - a common password or word
Breaches  FOUND in known breaches 52,373,976 times
Result    FAIL - do not use this password anywhere
```

## Install

Requires Python 3.10 or later. From a copy of this repository:

```bash
pip install .
```

## Usage

```bash
breachwatch                        # hidden prompt, strength and breach check
breachwatch --no-network           # strength only, fully offline
breachwatch --json                 # machine-readable output
breachwatch --timeout 10           # network connect/read timeout in seconds
breachwatch --min-tier strong      # require at least "Strong" to pass
breachwatch --version
```

`python -m breachwatch.cli` works the same way without installing the command.

Passwords are never accepted as arguments, because arguments end up in shell history and process listings. When stdin is piped, the first line is used, which suits password managers and scripts:

```bash
your-password-manager show example.com | breachwatch --json
```

Avoid `echo 'my password' | breachwatch`: it puts the password in your shell history.

Color is used only on a terminal, and is turned off by setting `NO_COLOR`.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Pass: meets the minimum tier and was not found in a breach (or `--no-network` was used). |
| `1` | Error: bad arguments, no usable input, cancelled, or the breach check could not finish. |
| `2` | Fail: found in a breach, or below `--min-tier` (default `moderate`). |

A definite failure outranks an incomplete check: a weak password returns `2` even if HIBP is unreachable. A strong one returns `1`, never `0`, because its breach status is unknown.

### JSON output

```json
{
  "version": "1.0.0",
  "strength": {
    "tier": "very-weak",
    "effective_entropy_bits": 21.2,
    "pool_entropy_bits": 72.3,
    "shannon_entropy_bits": 36.1,
    "pool_size": 95,
    "length": 11,
    "patterns": [
      "common_word",
      "sequence"
    ]
  },
  "breach": {
    "status": "breached",
    "count": 400410,
    "error": null
  },
  "policy": {
    "min_tier": "moderate",
    "passed": false
  },
  "exit_code": 2
}
```

- `breach.status` is `not_found`, `breached`, `skipped` or `error`. `count` is `null` when no check was completed.
- `policy.passed` covers strength only. Use `exit_code` for the overall result.
- If the password cannot be read, the output is `{"error": "...", "exit_code": 1}`. Usage errors go to stderr as text.
- The password and its hash are never included. The length, entropy and pattern names are, and they would help someone guess the password, so treat saved results as sensitive.

## How it works

### Breach check

```mermaid
sequenceDiagram
    participant U as You
    participant P as breachwatch (local)
    participant H as HIBP range API
    U->>P: password (hidden input)
    P->>P: SHA-1, split into 5 + 35 hex characters
    P->>H: GET /range/{first 5} with Add-Padding: true
    H-->>P: every known suffix for that prefix, plus padding
    P->>P: drop padding (count 0), match the 35-character suffix
    P-->>U: breach count
```

HIBP learns only the 5-character prefix, one of 1,048,576 possible values and shared by many different passwords. Padding adds random entries with a count of 0, so the size of the encrypted response says less about which prefix was requested.

If any line of the response is malformed, the check fails instead of skipping the line. Skipping could turn a breached password into a false "not found".

### Strength estimate

`length x log2(character pool)` is only right for randomly generated passwords. breachwatch looks for repeated characters, sequences, keyboard walks, repeated blocks, years and common words (including spellings like `P@ssw0rd`), then finds the cheapest way to describe the password using those patterns plus individual characters. That is the **effective entropy**, and it sets the tier:

| Tier | Effective entropy |
| ---- | ----------------- |
| Very Weak | under 28 bits |
| Weak | 28 to under 40 |
| Moderate | 40 to under 60 |
| Strong | 60 to under 80 |
| Very Strong | 80 or more |

Pool entropy and Shannon entropy are included in the JSON output for comparison.

### Layout

| File | Purpose |
| ---- | ------- |
| `breachwatch/entropy.py` | Entropy, pattern detection and tiers. No I/O. |
| `breachwatch/hibp.py` | k-anonymity client, response parsing and padding. |
| `breachwatch/cli.py` | Input, output, policy and exit codes. |

## Threat model and limitations

**Protected against**

- Shell history and process listings: there is no password argument, and mistyped arguments are not repeated in error messages.
- Shoulder surfing: input is hidden, and breachwatch refuses to read from a terminal that cannot hide it.
- HIBP or a network observer learning the password: only the hash prefix is sent, over HTTPS.
- Leaks through output: errors use fixed messages and never show a traceback.

**Not protected against**

- A compromised computer, such as one with a keylogger or malware that reads memory. Python cannot reliably erase strings from memory.
- Someone linking your IP address to a hash prefix. HIBP sees both.

**Limits of the results**

- "Not found" means the password is not in HIBP's data. It does not mean it is safe.
- Entropy is an estimate. The word list is small and English-centered, so names, dictionary words, other languages and personal details can be missed.
- Passphrases are overrated, because most dictionary words are scored as if their letters were random.
- Tier limits are a judgment call, not a standard.

For real accounts, use a password manager to generate a unique password for each one, and turn on multi-factor authentication.

## Development

```bash
pip install -e ".[dev]"
pytest
```

Tests use fake HTTP responses, and a fixture fails any test that tries to open a network connection.

## License

[MIT](LICENSE)
