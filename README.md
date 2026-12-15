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

Each matching line contributes at most one count per distinct valid IPv4 address. A proxy and a client on the same line can both appear in the results. Check the original source field before attributing a failure. IPv6 is outside this parser's scope.
