# -*- coding: utf-8 -*-
"""compat_api 单测：Anthropic /v1/messages 与 OpenAI /v1/responses 兼容层。

全离线：不碰上游，也不走 relay 的真实网络路径（relay 被替换成按行喂 chunk）。
覆盖：
  - messages_to_chat / responses_to_chat 的请求翻译（含工具、tool_result、图片）
  - AnthropicSink / ResponsesSink 的事件流序列
  - 非流式响应体形状、错误体换形
  - 路由入口与 gate 错误体
运行：python -m unittest tests.test_compat
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import compat_api as ca          # noqa: E402
import openai_proxy as ox        # noqa: E402


class FakeHandler:
    headers = {}

    def __init__(self):
        self.chunks = []
        self.sent = None
        self.streamed = False

    def _begin_stream(self, status=200, ctype="text/event-stream; charset=utf-8"):
        self.streamed = True

    def _write_chunk(self, data):
        self.chunks.append(data.decode("utf-8") if isinstance(data, bytes) else str(data))

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        self.sent = (code, body)

    def events(self):
        out = []
        for c in self.chunks:
            for line in c.split("\n"):
                if line.startswith("data:"):
                    out.append(json.loads(line[5:].strip()))
        return out


def _chunk(**delta):
    return "data: %s\n" % json.dumps({"choices": [{"index": 0, "delta": delta}]},
                                     ensure_ascii=False)


class TestMessagesToChat(unittest.TestCase):
    def test_system_and_plain_user(self):
        chat, n = ca.messages_to_chat({
            "model": "CA-默认", "max_tokens": 128, "temperature": 0.3,
            "system": [{"type": "text", "text": "你是助手"}, {"type": "text", "text": "简答"}],
            "messages": [{"role": "user", "content": [{"type": "text", "text": "你好"}]}],
        })
        self.assertEqual(chat["model"], "CA-默认")
        self.assertEqual(chat["max_tokens"], 128)
        self.assertEqual(chat["temperature"], 0.3)
        self.assertFalse(chat["stream"])
        self.assertEqual(chat["messages"][0], {"role": "system", "content": "你是助手简答"})
        self.assertEqual(chat["messages"][1], {"role": "user", "content": "你好"})
        self.assertGreater(n, 0)

    def test_tool_use_and_tool_result_order(self):
        """tool_result 必须紧跟 assistant 的 tool_calls，再是本轮用户文本。"""
        chat, _ = ca.messages_to_chat({
            "model": "CA-x",
            "messages": [
                {"role": "user", "content": "列一下目录"},
                {"role": "assistant", "content": [
                    {"type": "text", "text": "我来看看"},
                    {"type": "tool_use", "id": "toolu_1", "name": "list_dir",
                     "input": {"path": "E:\\AI"}}]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1",
                     "content": [{"type": "text", "text": "a, b"}]},
                    {"type": "text", "text": "继续"}]},
            ],
        })
        roles = [m["role"] for m in chat["messages"]]
        self.assertEqual(roles, ["user", "assistant", "tool", "user"])
        a = chat["messages"][1]
        self.assertEqual(a["content"], "我来看看")
        self.assertEqual(a["tool_calls"][0]["id"], "toolu_1")
        self.assertEqual(json.loads(a["tool_calls"][0]["function"]["arguments"]),
                         {"path": "E:\\AI"})
        self.assertEqual(chat["messages"][2], {"role": "tool", "tool_call_id": "toolu_1",
                                               "content": "a, b"})
        self.assertEqual(chat["messages"][3]["content"], "继续")

    def test_tools_and_choice(self):
        chat, _ = ca.messages_to_chat({
            "model": "CA-x", "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"name": "read_file", "description": "读文件",
                       "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}],
            "tool_choice": {"type": "any"},
        })
        self.assertEqual(chat["tools"][0]["function"]["name"], "read_file")
        self.assertEqual(chat["tools"][0]["function"]["parameters"]["type"], "object")
        self.assertEqual(chat["tool_choice"], "required")

    def test_image_block(self):
        chat, _ = ca.messages_to_chat({
            "model": "CA-x",
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "看图"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                             "data": "AAA"}}]}],
        })
        parts = chat["messages"][0]["content"]
        self.assertEqual(parts[0], {"type": "text", "text": "看图"})
        self.assertEqual(parts[1]["image_url"]["url"], "data:image/png;base64,AAA")


class TestResponsesToChat(unittest.TestCase):
    def test_instructions_and_function_roundtrip(self):
        chat, n = ca.responses_to_chat({
            "model": "CA-x", "instructions": "你是编码 agent", "max_output_tokens": 256,
            "input": [
                {"type": "message", "role": "user",
                 "content": [{"type": "input_text", "text": "列目录"}]},
                {"type": "function_call", "call_id": "call_a", "name": "list_dir",
                 "arguments": '{"path":"E:\\\\AI"}'},
                {"type": "function_call_output", "call_id": "call_a", "output": "a, b"},
                {"type": "reasoning", "encrypted_content": "xxx"},
                {"type": "message", "role": "user",
                 "content": [{"type": "input_text", "text": "继续"}]},
            ],
            "tools": [{"type": "function", "name": "list_dir", "description": "列目录",
                       "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}],
        })
        self.assertEqual(chat["max_tokens"], 256)
        roles = [m["role"] for m in chat["messages"]]
        self.assertEqual(roles, ["system", "user", "assistant", "tool", "user"])
        self.assertEqual(chat["messages"][2]["tool_calls"][0]["id"], "call_a")
        self.assertEqual(chat["messages"][3]["tool_call_id"], "call_a")
        self.assertEqual(chat["tools"][0]["function"]["name"], "list_dir")
        self.assertGreater(n, 0)

    def test_parallel_function_calls_merge(self):
        chat, _ = ca.responses_to_chat({
            "model": "CA-x",
            "input": [
                {"type": "message", "role": "user", "content": "两个一起"},
                {"type": "function_call", "call_id": "c1", "name": "a", "arguments": "{}"},
                {"type": "function_call", "call_id": "c2", "name": "b", "arguments": "{}"},
            ],
        })
        a = chat["messages"][-1]
        self.assertEqual(a["role"], "assistant")
        self.assertEqual([t["id"] for t in a["tool_calls"]], ["c1", "c2"])

    def test_string_input_and_json_schema(self):
        chat, _ = ca.responses_to_chat({
            "model": "CA-x", "input": "hello",
            "text": {"format": {"type": "json_schema", "name": "out",
                                "schema": {"type": "object"}, "strict": True}},
        })
        self.assertEqual(chat["messages"], [{"role": "user", "content": "hello"}])
        self.assertEqual(chat["response_format"]["json_schema"]["name"], "out")


class TestAnthropicSink(unittest.TestCase):
    def _sink(self):
        h = FakeHandler()
        s = ca.AnthropicSink(h, "CA-默认", {}, 400)
        return h, s

    def test_stream_text_and_tool(self):
        h, s = self._sink()
        s._begin_stream()
        s._write_chunk(_chunk(content="你").encode())
        s._write_chunk(_chunk(content="好").encode())
        s._write_chunk(_chunk(tool_calls=[{"index": 0, "id": "call_1",
                                           "function": {"name": "list_dir", "arguments": ""}}]).encode())
        s._write_chunk(_chunk(tool_calls=[{"index": 0,
                                           "function": {"arguments": '{"path":"E:"}'}}]).encode())
        s._write_chunk(b"data: [DONE]\n\n")
        ev = [e["type"] for e in h.events()]
        self.assertEqual(ev[0], "message_start")
        self.assertIn("content_block_start", ev)
        self.assertEqual(ev[-2], "message_delta")
        self.assertEqual(ev[-1], "message_stop")

        evs = h.events()
        text = "".join(e["delta"]["text"] for e in evs
                       if e["type"] == "content_block_delta" and e["delta"]["type"] == "text_delta")
        self.assertEqual(text, "你好")
        tool_start = [e for e in evs if e["type"] == "content_block_start"
                      and e["content_block"]["type"] == "tool_use"][0]
        self.assertEqual(tool_start["content_block"]["name"], "list_dir")
        # 文本块必须先于工具块关闭
        stops = [e["index"] for e in evs if e["type"] == "content_block_stop"]
        self.assertLess(stops[0], tool_start["index"])
        self.assertEqual(evs[-2]["delta"]["stop_reason"], "end_turn")

    def test_tool_finish_reason_maps_to_tool_use(self):
        h, s = self._sink()
        s._begin_stream()
        s._write_chunk(_chunk(content="x").encode())
        s._write_chunk(("data: %s\n" % json.dumps(
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})).encode())
        s._write_chunk(b"data: [DONE]\n")
        self.assertEqual(h.events()[-2]["delta"]["stop_reason"], "tool_use")

    def test_finalize_without_done(self):
        h, s = self._sink()
        s._begin_stream()
        s._write_chunk(_chunk(content="hi").encode())
        s.finalize()
        self.assertEqual(h.events()[-1]["type"], "message_stop")
        self.assertEqual(s.buf, "")

    def test_non_stream_body(self):
        h, s = self._sink()
        s._send(200, {"id": "chatcmpl-1", "choices": [{"index": 0, "finish_reason": "tool_calls",
                     "message": {"role": "assistant", "content": "看",
                                 "tool_calls": [{"id": "call_1", "type": "function",
                                                 "function": {"name": "f", "arguments": '{"a":1}'}}]}}],
                     "usage": {"prompt_tokens": 12, "completion_tokens": 34}})
        code, body = h.sent
        self.assertEqual(code, 200)
        self.assertEqual(body["type"], "message")
        self.assertEqual(body["stop_reason"], "tool_use")
        self.assertEqual(body["content"][0], {"type": "text", "text": "看"})
        self.assertEqual(body["content"][1]["input"], {"a": 1})
        self.assertEqual(body["usage"], {"input_tokens": 12, "output_tokens": 34})

    def test_error_shape(self):
        h, s = self._sink()
        s._send(400, {"error": {"message": "Tabbit 通道不支持工具调用", "type": "invalid_request_error"}})
        code, body = h.sent
        self.assertEqual(code, 400)
        self.assertEqual(body["type"], "error")
        self.assertEqual(body["error"]["type"], "invalid_request_error")
        self.assertIn("Tabbit", body["error"]["message"])


class TestResponsesSink(unittest.TestCase):
    def _sink(self):
        h = FakeHandler()
        s = ca.ResponsesSink(h, "CA-x", {}, 400)
        return h, s

    def test_stream_text(self):
        h, s = self._sink()
        s._begin_stream()
        s._write_chunk(_chunk(content="he").encode())
        s._write_chunk(_chunk(content="llo").encode())
        s._write_chunk(("data: %s\n" % json.dumps(
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
             "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12}})).encode())
        s._write_chunk(b"data: [DONE]\n")
        evs = h.events()
        types = [e["type"] for e in evs]
        self.assertEqual(types[0], "response.created")
        self.assertIn("response.output_text.delta", types)
        self.assertEqual(types[-1], "response.completed")
        done = evs[-1]["response"]
        self.assertEqual(done["status"], "completed")
        self.assertEqual(done["output"][0]["content"][0]["text"], "hello")
        self.assertEqual(done["usage"]["total_tokens"], 12)

    def test_stream_function_call(self):
        h, s = self._sink()
        s._begin_stream()
        s._write_chunk(_chunk(tool_calls=[{"index": 0, "id": "call_9",
                                           "function": {"name": "list_dir", "arguments": '{"pa'}}]).encode())
        s._write_chunk(_chunk(tool_calls=[{"index": 0,
                                           "function": {"arguments": 'th":"E:"}'}}]).encode())
        s._write_chunk(b"data: [DONE]\n")
        evs = h.events()
        added = [e for e in evs if e["type"] == "response.output_item.added"
                 and e["item"]["type"] == "function_call"][0]
        self.assertEqual(added["item"]["name"], "list_dir")
        fc = evs[-1]["response"]["output"][0]
        self.assertEqual(fc["type"], "function_call")
        self.assertEqual(fc["call_id"], "call_9")
        self.assertEqual(json.loads(fc["arguments"]), {"path": "E:"})

    def test_non_stream_body(self):
        h, s = self._sink()
        s._send(200, {"choices": [{"index": 0, "finish_reason": "stop",
                                   "message": {"role": "assistant", "content": "ok"}}],
                      "usage": {"prompt_tokens": 3, "completion_tokens": 1}})
        code, body = h.sent
        self.assertEqual(code, 200)
        self.assertEqual(body["object"], "response")
        self.assertEqual(body["output"][0]["content"][0]["type"], "output_text")
        self.assertEqual(body["usage"]["total_tokens"], 4)

    def test_error_shape(self):
        h, s = self._sink()
        s._send(429, {"error": {"message": "限流", "type": "rate_limit"}})
        code, body = h.sent
        self.assertEqual(code, 429)
        self.assertEqual(body["error"]["message"], "限流")


class TestRouteWiring(unittest.TestCase):
    """走一遍入口：gate 通过 → 请求翻译 → relay（替换成假实现）→ 事件流。"""

    def _relay(self, handler, body):
        self.seen = body
        handler._begin_stream()
        handler._write_chunk(_chunk(content="hi").encode())
        handler._write_chunk(b"data: [DONE]\n\n")

    def test_messages_route(self):
        h = FakeHandler()
        with mock.patch.object(ox, "gate", return_value=True), \
             mock.patch.object(ox, "relay", side_effect=self._relay):
            ca.messages(h, {"model": "CA-默认", "max_tokens": 16,
                            "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(self.seen["model"], "CA-默认")
        self.assertEqual(self.seen["max_tokens"], 16)
        self.assertEqual(h.events()[0]["type"], "message_start")
        self.assertEqual(h.events()[-1]["type"], "message_stop")

    def test_responses_route(self):
        h = FakeHandler()
        with mock.patch.object(ox, "gate", return_value=True), \
             mock.patch.object(ox, "relay", side_effect=self._relay):
            ca.responses(h, {"model": "CA-x", "input": "hi"})
        self.assertEqual(self.seen["model"], "CA-x")
        self.assertEqual(h.events()[0]["type"], "response.created")

    def test_gate_error_is_reshaped(self):
        h = FakeHandler()
        def fake_gate(g):
            g._send(401, {"error": {"message": "bad key", "type": "auth_error"}})
            return False
        with mock.patch.object(ox, "gate", side_effect=fake_gate):
            ca.messages(h, {"model": "x", "messages": []})
        code, body = h.sent
        self.assertEqual(code, 401)
        self.assertEqual(body["type"], "error")
        self.assertEqual(body["error"]["message"], "bad key")

    def test_broken_body_returns_400(self):
        h = FakeHandler()
        with mock.patch.object(ox, "gate", return_value=True):
            ca.messages(h, {"model": "x", "messages": "not-a-list"})
        code, body = h.sent
        self.assertEqual(code, 400)
        self.assertEqual(body["type"], "error")

    def test_count_tokens(self):
        """Claude Code 的 /v1/messages/count_tokens：给个量级估计，别 404。"""
        h = FakeHandler()
        with mock.patch.object(ox, "gate", return_value=True):
            ca.count_tokens(h, {"model": "x",
                                "messages": [{"role": "user", "content": "hello world"}]})
        code, body = h.sent
        self.assertEqual(code, 200)
        self.assertGreaterEqual(body["input_tokens"], 1)


if __name__ == "__main__":
    unittest.main()
