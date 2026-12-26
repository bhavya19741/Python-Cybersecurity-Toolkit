# Python Cybersecurity Toolkit

Small Python exercises in file integrity, authentication logs and password rules. The runtime uses only the standard library.

## Reproduce a finding

From the project root with Python 3.12 or newer, run

```sh
python log_analyzer.py sample_auth.log
python -m unittest discover -v
```

Compare the reported counts with the sample log. A threshold alert is a reason to review the source and timing of failures. It cannot establish who made the requests.

The tests cover a known SHA-256 digest, a missing file, password classifications, repeated failures and a loopback listener. Use synthetic passwords only. A complexity check cannot measure password reuse or exposure.

The TCP exercise is for authorized local labs. CI uses a temporary listener on the test machine.

## Counting rule

Each matching line contributes at most one count per distinct valid IPv4 or IPv6 address. A proxy and a client on the same line can both appear in the results. Check the original source field before attributing a failure. Bracket IPv6 addresses when a port follows. IPv4-mapped addresses count with their IPv4 equivalents. Unreadable input exits 2.

## Verify a downloaded file

Use Python 3.12 or newer. To try both modes, create a file with the three bytes `abc` in a disposable folder and run the following from the repository root with the file path adjusted as needed.

```sh
python hash_generator.py abc.bin
python hash_generator.py abc.bin --check ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
```

The first command prints just the digest. The second exits 0 for a match, 1 for a mismatch or 2 for invalid input or a read failure. Editing a single byte should produce exit 1. Use a checksum from a trusted publisher when checking real downloads. A matching digest alone cannot establish who published the file.

## Check sample password rules

Run `python password_checker.py` in an interactive terminal with a synthetic example. If hidden input is unavailable, the program exits with status 2 before accepting visible input. Cancelling the prompt returns 130. The report lists which rules passed without printing the sample.

Run `python log_analyzer.py sample_auth.log --summary` for JSON totals without addresses. A high `without_address` count means the address threshold may miss failures. Check the log format before relying on the alert count.

For a trusted rotated log use `python log_analyzer.py auth.log.1.gz --summary`. The reader processes gzip lines directly. Corrupt or truncated archives exit 2. Check the exit status before parsing output.

Use `python log_analyzer.py sample_auth.log --summary --fail-on-alert` in a local check. Exit 1 means an address reached the threshold, 0 means none did, and 2 signals an input error. Without the flag, alerts still exit 0.

For plain text on standard input, run `python log_analyzer.py - --summary < sample_auth.log`. The summary appears after the stream closes. Use a file path for gzip input.

The analyzer counts SSH `Failed publickey` and `Failed keyboard-interactive/pam` lines. Multiple methods can fail in a single session, so counts describe log lines, not unique sessions.

Supply UTF-8 log files. A decoding error stops analysis with exit 2 and sends the diagnostic to stderr. No partial JSON totals are printed.

Use `python hash_generator.py - < sample_auth.log` for binary standard input. Add `--check` with a trusted SHA-256 digest to verify the stream. Use `./-` for a file literally named `-`.

Piped logs use UTF-8 even on Windows with a legacy console code page. Convert other encodings before piping.

For `login failed rhost=192.0.2.1 via 198.51.100.1`, use `--source-field rhost` to count only the client. `src` is also supported. Fields are whitespace-separated and case-sensitive. Missing, repeated or ambiguous fields increment `without_address` instead of falling back to the proxy.

The offline password exercise marks exact repetitions such as `Ab1!Ab1!Ab1!` weak even if all character checks pass. It cannot estimate guessing time or identify breached passwords.

A zero-byte `.gz` file has no archive header and exits 2. A valid gzip archive containing an empty log returns zero matching lines.

Explicit source fields accept a single IP or endpoint such as `src=[2001:db8::1]:443`. Network prefixes, mixed lists and out-of-range ports count as unattributed.

Each uncompressed line is limited to 1 MiB including its line ending. Larger lines stop processing with exit 2 before any totals are printed. This limit applies to files, gzip and standard input.

For monitoring, combine `--source-field src --require-source --fail-on-alert`. An unattributed failure exits 2 without partial output, even if another address reached the alert threshold. This does not establish coverage of lines that never matched a failure phrase.

Use `--require-data` when a log feed should be active. Empty or blank input exits 2 without producing a summary. A nonblank record only confirms input was present. It does not verify freshness or format.

In free-text logs, a bracketed IP followed by a colon needs a numeric port in range. An incomplete bracket or invalid port excludes that address. Other valid addresses on the line can still count.
