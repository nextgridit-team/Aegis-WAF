#!/usr/bin/env python3
"""Stdlib self-test for the request-smuggling harness helpers and case table."""
import base64
import datetime
import json
import unittest

import request_smuggling_cases as cases
import request_smuggling_lib as lib


class CatalogueTest(unittest.TestCase):
    def test_case_count_groups_and_ids(self):
        catalogue = cases.all_cases()
        self.assertGreaterEqual(len(catalogue), 60)
        self.assertEqual(len({case["id"] for case in catalogue}), len(catalogue))
        for group in lib.GROUPS:
            self.assertGreaterEqual(sum(1 for case in catalogue if case["group"] == group), 12, group)
        for case in catalogue:
            self.assertIn(case["expected"], lib.OUTCOMES, case["id"])
            self.assertIn(case["transport"], ("http1", "h2"), case["id"])
            self.assertTrue(case["name"], case["id"])

    def test_documentation_hosts_only(self):
        for host in lib.HOSTS.values():
            self.assertTrue(host.endswith(".example"), host)
        catalogue = cases.all_cases()
        for case in catalogue:
            for stage, host in lib.HOSTS.items():
                if case["transport"] == "http1":
                    exchanges = case["exchanges"](host, case["id"])
                    self.assertTrue(exchanges, case["id"])
                    for exchange in exchanges:
                        raw = exchange["bytes"]
                        self.assertIsInstance(raw, bytes, case["id"])
                        self.assertGreater(len(raw), 0, case["id"])
                        self.assertIn(host.encode(), raw, f"{case['id']} {stage}")
                        self.assertNotIn(b"http://localhost", raw, case["id"])
                else:
                    spec = case["h2"](host, case["id"])
                    headers = spec["headers"]
                    names = [name.decode("latin1") for name, _ in headers]
                    self.assertEqual(names[:4], [":method", ":scheme", ":path", ":authority"], case["id"])
                    self.assertEqual(headers[3][1].decode("latin1"), host, case["id"])

    def test_differential_cases_name_a_follow_up(self):
        for case in cases.all_cases():
            if case["expected"] == "differential":
                self.assertTrue(case.get("finding"), f"{case['id']} has no follow-up issue")
                self.assertTrue(case.get("severity"), f"{case['id']} has no severity")

    def test_unparseable_form_cases_record_the_parser_difference(self):
        by_id = {case["id"]: case for case in cases.all_cases()}
        for case_id in ("field-form-semicolon", "field-form-invalid-percent"):
            self.assertEqual(by_id[case_id]["expected"], "differential", case_id)
            self.assertEqual((by_id[case_id]["severity"], by_id[case_id]["finding"]), ("low", "#1475"), case_id)

    def test_required_framing_cases_present(self):
        ids = {case["id"] for case in cases.all_cases()}
        for required in ("frame-cl-te", "frame-dup-cl-same", "frame-dup-cl-conflict", "h2-content-length-te-conflict"):
            self.assertIn(required, ids)
        by_id = {case["id"]: case for case in cases.all_cases()}
        self.assertEqual(by_id["frame-cl-te"]["expected"], "rejected")
        self.assertEqual(by_id["frame-dup-cl-same"]["expected"], "rejected")
        self.assertEqual(by_id["frame-dup-cl-conflict"]["expected"], "rejected")

    def test_multipart_filename_star_decision_pinned(self):
        # Aegis keeps decoding RFC 5987 filename*: a part named only through it
        # is refused, a payload in it beside a plain filename is refused, and
        # the Go/Node reading difference for a benign part stays recorded.
        by_id = {case["id"]: case for case in cases.all_cases()}
        self.assertEqual(by_id["field-multipart-filename-star"]["expected"], "rejected")
        self.assertEqual(by_id["field-multipart-filename-star-payload"]["expected"], "rejected")
        both = by_id["field-multipart-filename-both"]
        self.assertEqual((both["expected"], both["severity"], both["finding"]), ("differential", "low", "#512"))

    def test_unparseable_query_cases_record_the_parser_difference(self):
        by_id = {case["id"]: case for case in cases.all_cases()}
        for case_id in ("field-semicolon-query", "field-mixed-percent-query"):
            self.assertEqual(by_id[case_id]["expected"], "differential", case_id)
            self.assertEqual((by_id[case_id]["severity"], by_id[case_id]["finding"]), ("low", "#1475"), case_id)
        self.assertEqual(by_id["field-encoded-semicolon-query"]["expected"], "normalised")


class H2EncodingTest(unittest.TestCase):
    def test_hpack_length_prefixes(self):
        self.assertEqual(lib.encode_hpack_length(3, 4, 0x00), b"\x03")
        self.assertEqual(lib.encode_hpack_length(5, 7, 0x00), b"\x05")
        self.assertEqual(lib.encode_hpack_length(200, 7, 0x00), b"\x7f\x49")

    def test_hpack_literal_encodes_name_and_value(self):
        encoded = lib.hpack_literal(b":method", b"GET")
        self.assertEqual(encoded, b"\x00\x07:method\x03GET")
        long_value = b"x" * 130
        encoded = lib.hpack_literal(b"x", long_value)
        self.assertEqual(encoded[:3], b"\x00\x01x")
        self.assertEqual(encoded[3], 0x7F)
        self.assertEqual(encoded[4], 3)

    def test_h2_headers_start_with_pseudo_headers(self):
        headers = lib.h2_request_headers("go.framing.example", "case-1", method="POST", path="/p?x=1", headers=[("content-length", "2")])
        names = [name.decode() for name, _ in headers]
        self.assertEqual(names[:4], [":method", ":scheme", ":path", ":authority"])
        self.assertIn("x-case-id", names)
        self.assertEqual(dict((name.decode(), value.decode()) for name, value in headers)[":authority"], "go.framing.example")


def receipt(path="/probe", raw_query="", query=None, form=None, body=b"", form_error=False, multipart=None, json_value=None, json_valid=False):
    return {
        "method": "POST",
        "path": path,
        "raw_query": raw_query,
        "query": query or {},
        "query_error": False,
        "body_b64": base64.b64encode(body).decode(),
        "form": form or {},
        "form_error": form_error,
        "json_valid": json_valid,
        "json_value": json_value,
        "multipart_error": "",
        "multipart_fields": multipart or [],
    }


class CompareTest(unittest.TestCase):
    def test_identical_views_match(self):
        view = [lib.canonical_request(receipt(query={"a": ["1"]}))]
        self.assertEqual(lib.compare_views({"go": view, "node": view, "nginx": view}), [])

    def test_query_and_raw_query_differences_detected(self):
        left = [lib.canonical_request(receipt(raw_query="a=1;b=2"))]
        right = [lib.canonical_request(receipt(raw_query=""))]
        differences = lib.compare_views({"direct": left, "go": right})
        self.assertTrue(any("raw_query differs" in item for item in differences))
        left = [lib.canonical_request(receipt(query={"a": ["1"]}))]
        right = [lib.canonical_request(receipt(query={"a": ["2"]}))]
        self.assertTrue(any("query differs" in item for item in lib.compare_views({"go": left, "node": right})))

    def test_form_and_multipart_differences_detected(self):
        left = [lib.canonical_request(receipt(form={"a": ["1"]}))]
        right = [lib.canonical_request(receipt(form={"a": ["1;b=2"]}, form_error=True))]
        differences = lib.compare_views({"direct": left, "node": right})
        self.assertTrue(any("form" in item for item in differences))
        left = [lib.canonical_request(receipt(multipart=[{"name": "upload", "filename": "café.txt", "value_b64": "YQ=="}]))]
        right = [lib.canonical_request(receipt(multipart=[{"name": "upload", "filename": "", "value_b64": "YQ=="}]))]
        differences = lib.compare_views({"direct": left, "node": right})
        self.assertTrue(any("multipart" in item for item in differences))

    def test_request_count_difference_detected(self):
        view = [lib.canonical_request(receipt())]
        differences = lib.compare_views({"direct": view + view, "go": view})
        self.assertTrue(any("received 1 requests" in item for item in differences))


class ClassifyTest(unittest.TestCase):
    def stage(self, rejected=False, forwarded=True, count=1, requests=None, body_error=""):
        return {
            "aegis_rejected": rejected,
            "forwarded": forwarded,
            "receipt_count": count,
            "requests": requests if requests is not None else [],
            "aegis_body_error": body_error,
        }

    def test_all_rejected(self):
        stages = {name: self.stage(rejected=True, forwarded=False, count=0) for name in lib.SERVICES}
        outcome, details = lib.classify_case({"transport": "http1"}, stages)
        self.assertEqual(outcome, "rejected")
        self.assertEqual(details, [])

    def test_normalised_when_views_agree(self):
        view = [lib.canonical_request(receipt())]
        stages = {name: self.stage(requests=view) for name in lib.SERVICES}
        outcome, details = lib.classify_case({"transport": "http1"}, stages, reference=view)
        self.assertEqual((outcome, details), ("normalised", []))

    def test_mixed_rejection_is_differential(self):
        view = [lib.canonical_request(receipt())]
        stages = {
            "go": self.stage(requests=view),
            "node": self.stage(rejected=True, forwarded=False, count=0),
            "nginx": self.stage(requests=view),
        }
        outcome, details = lib.classify_case({"transport": "http1"}, stages)
        self.assertEqual(outcome, "differential")
        self.assertTrue(details)

    def test_forwarded_without_upstream_receipt_is_differential(self):
        stages = {name: self.stage(count=0) for name in lib.SERVICES}
        outcome, details = lib.classify_case({"transport": "http1"}, stages)
        self.assertEqual(outcome, "differential")
        self.assertTrue(any("did not record" in detail for detail in details))

    def test_reference_normalisation_is_differential(self):
        sent = [lib.canonical_request(receipt(raw_query="a=1;b=2"))]
        forwarded = [lib.canonical_request(receipt(raw_query=""))]
        stages = {name: self.stage(requests=forwarded) for name in lib.SERVICES}
        outcome, details = lib.classify_case({"transport": "http1"}, stages, reference=sent)
        self.assertEqual(outcome, "differential")
        self.assertTrue(any("raw_query differs" in detail for detail in details))

    def test_aegis_body_error_is_differential(self):
        view = [lib.canonical_request(receipt(body=b"{}"))]
        stages = {name: self.stage(requests=view, body_error="duplicate JSON key") for name in lib.SERVICES}
        outcome, details = lib.classify_case({"transport": "http1"}, stages, reference=view)
        self.assertEqual(outcome, "differential")
        self.assertTrue(any("duplicate JSON key" in detail for detail in details))


class MatchH2RowsTest(unittest.TestCase):
    def row(self, row_id, case_id, stage, method, at):
        stamp = datetime.datetime.fromtimestamp(at, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"id": row_id, "at": stamp, "method": method, "host": lib.HOSTS[stage], "path_class": f"/cases/{case_id}/probe"}

    def test_neighbouring_case_row_is_not_matched(self):
        catalogue = cases.all_cases()
        rows = {stage: [] for stage in lib.SERVICES}
        rows["go"] = [
            self.row(20, "h2-get-basic", "go", "GET", 1700000000.01),
            self.row(21, "h2-host-header-mismatch", "go", "GET", 1700000000.62),
        ]
        matched = lib.match_h2_rows(catalogue, rows)
        self.assertNotIn(("h2-transfer-encoding-trailers", "go"), matched)
        self.assertEqual(matched[("h2-get-basic", "go")]["id"], 20)
        self.assertEqual(matched[("h2-host-header-mismatch", "go")]["id"], 21)

    def test_own_row_matches_late(self):
        catalogue = cases.all_cases()
        rows = {stage: [] for stage in lib.SERVICES}
        rows["node"] = [self.row(31, "h2-get-basic", "node", "GET", 1700000060.0)]
        matched = lib.match_h2_rows(catalogue, rows)
        self.assertEqual(matched[("h2-get-basic", "node")]["id"], 31)

    def test_row_with_other_method_is_not_matched(self):
        catalogue = cases.all_cases()
        rows = {stage: [] for stage in lib.SERVICES}
        rows["nginx"] = [self.row(41, "h2-get-basic", "nginx", "POST", 1700000000.0)]
        matched = lib.match_h2_rows(catalogue, rows)
        self.assertNotIn(("h2-get-basic", "nginx"), matched)

    def test_every_h2_case_path_carries_its_case_id(self):
        h2_cases = [case for case in cases.all_cases() if case["transport"] == "h2"]
        prefixes = set()
        for case in h2_cases:
            for stage in lib.SERVICES:
                spec = case["h2"](lib.HOSTS[stage], case["id"])
                path = dict(spec["headers"])[b":path"].decode("latin1")
                self.assertTrue(path.startswith(lib.case_path_prefix(case["id"])), case["id"])
                self.assertEqual(spec["method"], case["method"], case["id"])
            prefixes.add(lib.case_path_prefix(case["id"]))
        self.assertEqual(len(prefixes), len(h2_cases))

    def test_h2_path_keeps_its_original_shape(self):
        by_id = {case["id"]: case for case in cases.all_cases()}
        paged = dict(by_id["h2-get-basic"]["h2"](lib.HOSTS["go"], "h2-get-basic")["headers"])[b":path"]
        self.assertEqual(paged, b"/cases/h2-get-basic/probe?x=1")
        crlf = dict(by_id["h2-path-crlf"]["h2"](lib.HOSTS["go"], "h2-path-crlf")["headers"])[b":path"]
        self.assertEqual(crlf, b"/cases/h2-path-crlf/probe\r\nx: 1")

    def test_mismatch_print_shows_row_receipts_and_result(self):
        stages = {
            "go": {
                "aegis_row": {"id": 7, "path_class": "/cases/h2-get-basic/probe", "request_id": "r7"},
                "receipt_count": 1,
                "requests": [{"method": "GET", "path": "/cases/h2-get-basic/probe"}],
                "h2": {"responded": True, "rst_error": None, "closed": False},
            },
            "node": {
                "aegis_row": None,
                "receipt_count": 0,
                "requests": [],
                "h2": {"responded": False, "goaway_error": 11, "closed": True},
                "wire_statuses": [False],
            },
        }
        text = "\n".join(lib.mismatch_lines("h2-get-basic", stages))
        self.assertIn("/cases/h2-get-basic/probe", text)
        self.assertIn("r7", text)
        self.assertIn("count=1", text)
        self.assertIn("responded", text)
        self.assertIn("goaway_error", text)


class CaseFramingTest(unittest.TestCase):
    def test_raw_request_rendering(self):
        raw = cases.request_bytes("POST", "/probe", "go.framing.example", "frame-test", headers=["Content-Length: 2"], body=b"hi")
        self.assertEqual(
            raw,
            b"POST /probe HTTP/1.1\r\nHost: go.framing.example\r\nX-Case-Id: frame-test\r\nContent-Length: 2\r\n\r\nhi",
        )

    def test_multipart_body_structure(self):
        body = cases.multipart_body("bnd", [(['Content-Disposition: form-data; name="f"'], b"v")])
        self.assertEqual(body, b"--bnd\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--bnd--\r\n")

    def test_case_metadata_is_json_serialisable(self):
        for case in cases.all_cases():
            self.assertIsInstance(case["id"], str)
            self.assertIsInstance(case["exchanges"] if case["transport"] == "http1" else case["h2"], object)
            json.dumps({"id": case["id"], "group": case["group"], "expected": case["expected"]})


if __name__ == "__main__":
    unittest.main()
