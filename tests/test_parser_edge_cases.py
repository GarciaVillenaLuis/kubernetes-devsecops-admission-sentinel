import json, unittest
from k8s_admission_sentinel import KubernetesSecurityAuditor

class TestParserEdgeCases(unittest.TestCase):
    def setUp(self):
        self.auditor = KubernetesSecurityAuditor(target_level="restricted")
    def test_parse_json_manifest(self):
        docs = self.auditor.parse_manifest(json.dumps(
            {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "demo"}}))
        self.assertEqual(len(docs), 1)
        self.assertEqual(docs[0]["kind"], "Pod")
    def test_parse_empty_input(self):
        self.assertEqual(self.auditor.parse_manifest(""), [])
    def test_parse_yaml_manifest(self):
        docs = self.auditor.parse_manifest(
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n")
        self.assertTrue(docs)
        self.assertEqual(docs[0].get("kind"), "Pod")
    def test_parse_multi_document(self):
        text = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: b\n"
        docs = self.auditor.parse_manifest(text)
        self.assertGreaterEqual(len(docs), 1)

if __name__ == "__main__":
    unittest.main()
