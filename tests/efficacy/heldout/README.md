# Held-out efficacy sets

These request sets are the accuracy lane's convention for measuring a
detection change without tuning against the measurement: they are recorded
on the branch BEFORE the detection implementation lands (the commit that
adds this directory contains no detection logic), and the "before" numbers
come from that same commit. Do not edit a case to make a number look
better; add new cases only in a new commit that explains why.

Each class directory holds `cases.json` with two kinds of synthetic
requests, all sent to the local echo stack exactly like the legitimate
corpus in `tests/efficacy.py`:

- `attack`: technique variants for the class (the bypass families the
  issue's evidence lists). A detection change is expected to move these
  from allowed to blocked.
- `benign`: honest look-alikes — legitimate traffic that shares surface
  features with the technique (same characters, same structure, same
  vocabulary). A detection change must NOT move these to blocked; any
  held-out benign that starts blocking is a false positive the change
  introduced.

The harness replays every case against the bundled baseline policy and
records status, matched rule ids and a per-class summary in the report.
It never asserts on the results: the sets are a measurement, not a gate.
