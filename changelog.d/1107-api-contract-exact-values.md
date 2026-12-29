---
category: Fixed
title: API contract validation judges number values exactly and validates every repeated header line
---
- **Numbers that convert to zero under float64 are judged on their exact decimal.** A JSON number whose float64 conversion is zero while its written value is not is now validated on its exact decimal, the way values beyond the float64 range already are: the numeric bounds, `multipleOf`, `enum`, `const` and `uniqueItems` read the written value, in request bodies, serialized `number` parameters and form values alike, since parameter and form numbers now keep their exact text into validation. Zero and every value the float64 conversion represents keep their existing judgement.
- **Every repeated scalar header line is validated on its own.** A scalar header parameter now validates each repeated header line individually, as repeated query and cookie values already are, so a later value that breaks the declared schema on its own records its violation. A single header line is still judged exactly as written, and array header parameters keep the `simple` comma-separated form.
- **Verified on this change's commit.** The new regression cases in `internal/app/openapi_observe_value_shapes_test.go` fail before the change and pass with it, and the existing contract validation tests still record no violation on conforming requests.
