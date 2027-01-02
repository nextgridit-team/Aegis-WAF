#!/usr/bin/env python3
"""Self-test for tests/operator_olm_e2e.py."""
import importlib.util
import json
import unittest
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parent / "operator_olm_e2e.py"
_spec = importlib.util.spec_from_file_location("operator_olm_e2e", _SCRIPT)
assert _spec is not None and _spec.loader is not None
e2e = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(e2e)


class CatalogTest(unittest.TestCase):
    """The test catalog serves the bundle the package carries."""

    def documents(self, text):
        return [json.loads(line) for line in text.splitlines() if line.strip()]

    def test_catalog_names_the_bundle_package_and_channel(self):
        text = e2e.build_catalog(e2e.BUNDLE_DIR, "localhost:5001/aegis-waf-operator-bundle:v0.1.0")
        documents = self.documents(text)
        self.assertEqual([document["schema"] for document in documents],
                         ["olm.package", "olm.channel", "olm.bundle"])
        package, channel, bundle = documents

        self.assertEqual(package["name"], "aegis-waf-operator")
        self.assertEqual(package["defaultChannel"], "stable")
        self.assertEqual(channel["package"], "aegis-waf-operator")
        self.assertEqual(channel["entries"], [{"name": "aegis-waf-operator.v0.1.0"}])
        self.assertEqual(bundle["image"], "localhost:5001/aegis-waf-operator-bundle:v0.1.0")

        properties = {entry["type"]: entry["value"] for entry in bundle["properties"]}
        self.assertEqual(properties["olm.gvk"],
                         {"group": "aegis.nextgridit.com", "kind": "AegisWAF", "version": "v1alpha1"})
        self.assertEqual(properties["olm.package"],
                         {"packageName": "aegis-waf-operator", "version": "0.1.0"})

    def test_bundle_version_is_the_csv_image_version(self):
        self.assertEqual(e2e.bundle_version(), "v0.1.0")

    def test_operator_group_targets_the_install_namespace(self):
        documents = [
            document
            for document in e2e.catalog_manifest("localhost:5001/aegis-waf-operator-bundle:v0.1.0").split("\n---\n")
            if "kind: OperatorGroup" in document
        ]
        self.assertEqual(len(documents), 1)
        group = documents[0]
        self.assertNotIn("spec: {}", group)
        self.assertIn(f"  targetNamespaces:\n    - {e2e.NAMESPACE}\n", group + "\n")
        self.assertIn(f"  namespace: {e2e.NAMESPACE}\n", group + "\n")


if __name__ == "__main__":
    unittest.main()
