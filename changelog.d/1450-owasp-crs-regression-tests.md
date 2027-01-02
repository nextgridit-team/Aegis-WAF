---
category: Added
title: Official OWASP CRS regression tests run against Aegis
---
- **The official OWASP CRS regression corpus now checks Aegis on every pull request that touches inspection code, the rules or `go.mod`.** The check runs all 5,478 cases (5,484 stages) through Aegis's real request path at paranoia level 1 and at the level each case needs, compares the test expectation with Coraza on the unchanged rules and with Aegis, and fails on any difference that is not recorded with a reason in `internal/app/testdata/crs_regression_explained.json`. The pull request workflow splits the run into four shards; the local command is `go test -tags crsregression ./internal/app -run '^TestCRSRegression$'`.
- **The test guide publishes the figures next to the GoTestWAF results.** At commit `356a31d6`, 5,387 of 5,478 cases (98.3%) return the expected result at the required paranoia level; 244 difference records are explained by 186 deliberate Aegis decisions and 58 known Coraza and CRS-stack limits. The guide also tables which kinds of tests exist, their counts and where they run.
