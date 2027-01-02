import json
import unittest
from unittest.mock import patch
from darztech.agent.ollama import OllamaModel

class FakeResponse:
    def __init__(self, body): self.body = json.dumps(body).encode()
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self): return self.body

class OllamaModelTests(unittest.TestCase):
    def test_rejects_remote_endpoint(self):
        for endpoint in ("https://127.0.0.1:11434", "http://example.com:11434", "http://127.0.0.1:9999", "http://127.0.0.1:11434/path"):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError): OllamaModel(base_url=endpoint)
    def test_rejects_invalid_timeout(self):
        with self.assertRaises(ValueError): OllamaModel(timeout=0)
    @patch("darztech.agent.ollama.urlopen")
    def test_maps_tool_call(self, open_url):
        open_url.return_value = FakeResponse({"message": {"tool_calls": [{"function": {"name": "echo", "arguments": {"text": "local"}}}]}})
        result = OllamaModel().complete([{"role": "user", "content": "echo local"}], [])
        self.assertEqual(result, {"tool_call": {"name": "echo", "arguments": {"text": "local"}}})
        self.assertEqual(json.loads(open_url.call_args.args[0].data)["model"], "qwen3:8b")
    @patch("darztech.agent.ollama.urlopen")
    def test_maps_final_answer(self, open_url):
        open_url.return_value = FakeResponse({"message": {"content": "Done."}})
        self.assertEqual(OllamaModel().complete([{"role": "user", "content": "hello"}], []), {"content": "Done.", "stop": True})
    @patch("darztech.agent.ollama.urlopen")
    def test_multiple_calls_fail_closed(self, open_url):
        open_url.return_value = FakeResponse({"message": {"tool_calls": [{"function": {"name": "a", "arguments": {}}}, {"function": {"name": "b", "arguments": {}}}]}})
        self.assertEqual(OllamaModel().complete([{"role": "user", "content": "both"}], []),
                         {"error": "multiple_tool_calls_not_supported"})

if __name__ == "__main__": unittest.main()
