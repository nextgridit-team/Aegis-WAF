#!/usr/bin/env python3
"""Self-test for tests/operator_olm_e2e.py."""
import importlib.util
import inspect
import json
import unittest
from pathlib import Path
from unittest import mock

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


class HarnessTest(unittest.TestCase):
    """The harness starts its registry before the images are pushed to it."""

    def test_registry_starts_before_images_are_built(self):
        source = inspect.getsource(e2e.main)
        self.assertIn("start_registry()", source)
        self.assertIn("build_images(temp)", source)
        self.assertLess(source.index("start_registry()"), source.index("build_images(temp)"),
                        "main() pushes images before it starts the registry they go to")

    def test_start_registry_refuses_when_the_port_is_in_use(self):
        with mock.patch.object(e2e.socket, "create_connection", return_value=mock.MagicMock()), \
                mock.patch.object(e2e, "checked") as checked:
            with self.assertRaises(AssertionError) as caught:
                e2e.start_registry()
        self.assertIn(str(e2e.REGISTRY_PORT), str(caught.exception))
        checked.assert_not_called()

    def test_catalog_image_serves_its_configs(self):
        dockerfile = e2e.catalog_dockerfile()
        self.assertIn("FROM quay.io/operator-framework/opm:", dockerfile)
        self.assertIn('CMD ["serve", "/configs"]', dockerfile)

    def test_olm_install_waits_for_the_operators_it_uses(self):
        source = inspect.getsource(e2e.install_olm)
        self.assertIn('("olm-operator", "catalog-operator")', source)
        self.assertIn("deployment/{deployment}", source)
        self.assertNotIn('"--all"', source)


if __name__ == "__main__":
    unittest.main()
