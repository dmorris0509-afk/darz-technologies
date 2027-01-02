"""Loopback-only Ollama chat adapter; uses the Python standard library."""
from __future__ import annotations
import ipaddress
import json
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from typing import Any
from urllib.parse import urlsplit

class OllamaModel:
    """Local Ollama adapter with bounded requests and no remote endpoint support."""
    def __init__(self, model: str = "qwen3:8b", base_url: str = "http://127.0.0.1:11434", timeout: float = 90.0) -> None:
        if not isinstance(model, str) or not model.strip():
            raise ValueError("model must be a non-empty string")
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 1 <= timeout <= 300:
            raise ValueError("timeout must be between 1 and 300 seconds")
        parsed = urlsplit(base_url)
        if parsed.scheme != "http" or parsed.username or parsed.password or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("Ollama endpoint must be a plain loopback HTTP address")
        try:
            address = ipaddress.ip_address(parsed.hostname or "")
        except ValueError as exc:
            raise ValueError("Ollama endpoint must use a loopback IP address") from exc
        if not address.is_loopback or parsed.port not in (None, 11434):
            raise ValueError("Ollama endpoint must use loopback and port 11434")
        self.model = model.strip()
        self.base_url = f"http://{address.compressed}:11434"
        self.timeout = float(timeout)

    @staticmethod
    def _messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        converted = []
        for item in messages:
            role = item.get("role")
            if role == "tool":
                converted.append({"role": "tool", "content": json.dumps(item.get("content"), ensure_ascii=False)})
            elif role == "assistant" and isinstance(item.get("tool_call"), dict):
                call = item["tool_call"]
                converted.append({"role": "assistant", "content": "", "tool_calls": [{"function": {"name": call.get("name"), "arguments": call.get("arguments", {})}}]})
            elif role in {"system", "user", "assistant"}:
                converted.append({"role": role, "content": str(item.get("content", ""))})
            else:
                raise ValueError("unsupported message role")
        return converted

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
        payload = {"model": self.model, "messages": self._messages(messages), "stream": False}
        if tools:
            payload["tools"] = tools
        request = Request(self.base_url + "/api/chat", data=json.dumps(payload, ensure_ascii=False).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"local Ollama request failed: {type(exc).__name__}") from exc
        if not isinstance(body, dict) or not isinstance(body.get("message"), dict):
            raise RuntimeError("local Ollama returned an invalid chat response")
        message = body["message"]
        calls = message.get("tool_calls") or []
        if not isinstance(calls, list):
            return {"error": "invalid_tool_calls_container"}
        if len(calls) > 1:
            return {"error": "multiple_tool_calls_not_supported"}
        if calls:
            function = calls[0].get("function", {}) if isinstance(calls[0], dict) else {}
            arguments = function.get("arguments", {})
            return {"tool_call": {"name": function.get("name"), "arguments": arguments if isinstance(arguments, dict) else {}}}
        return {"content": str(message.get("content", "")), "stop": True}
