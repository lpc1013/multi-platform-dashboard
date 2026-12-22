# -*- coding: utf-8 -*-
"""Anthropic `/v1/messages` 与 OpenAI `/v1/responses` 兼容层（2026-12-01）。

**为什么需要**：本机反代只有一条真实管道 `openai_proxy.relay`（OpenAI chat 形态），
但两类 agent 客户端说的是别的方言：

  · Claude Code / Anthropic SDK  → `POST /v1/messages`，SSE 事件是
    message_start / content_block_* / message_delta / message_stop，
    工具调用是 `tool_use` block + `tool_result` block；
  · Codex CLI / OpenAI Responses → `POST /v1/responses`，SSE 事件是
    response.created / output_item.added / output_text.delta / response.completed，
    工具调用是 `function_call` item。

直连我们的 `/v1/chat/completions` 只会 404（社区网关 tabbit2api 也是靠同时提供
这两个端点才把 Codex / Claude Code 接下来）。

**做法**：不改 relay 一行。请求先翻译成 chat 形态交给 `relay`，再把 relay 写出的
东西（非流式 JSON / 流式 SSE 行）重新翻译成对方的事件流。relay 与上游的
重试、排队心跳、账号池、思考标签、审计都照常生效。

覆盖范围：
  · 文本流 / 非流式
  · 结构化工具调用（tool_use ↔ tool_calls ↔ function_call）
  · system / instructions、多轮 tool_result / function_call_output 回传
  · 图片（Anthropic image block → chat image_url data URI）
  · json_schema 输出（Responses `text.format` → chat `response_format`）
不覆盖：Anthropic 的 thinking 块（上游思考内容已由适配器折进 `<think>` 正文）、
Responses 的 store / 会话托管、files / vector_store / built-in tools。
"""
import json
import time
import uuid

# 结束原因映射：上游 finish_reason → 各家说法
_ANTHROPIC_STOP = {"stop": "end_turn", "length": "max_tokens",
                   "tool_calls": "tool_use", "function_call": "tool_use",
                   "content_filter": "end_turn"}


def _uid(prefix):
    return prefix + uuid.uuid4().hex[:24]


def _text_of(x):
    """Anthropic/Responses 里 content 可能是字符串、list[block]、dict。"""
    if x is None:
        return ""
    if isinstance(x, str):
        return x
    if isinstance(x, list):
        return "".join(_text_of(i) for i in x)
    if isinstance(x, dict):
        for k in ("text", "content", "output"):
            if k in x:
                return _text_of(x.get(k))
        return ""
    return str(x)


def _image_block(src):
    """Anthropic image block / Responses input_image → chat image_url block。"""
    if not isinstance(src, dict):
        return None
    iu = src.get("image_url")
    url = iu.get("url") if isinstance(iu, dict) else iu
    if not url:
        url = src.get("url")
    if not url:
        s = src.get("source") or {}
        if s.get("type") == "base64" and s.get("data"):
            url = "data:%s;base64,%s" % (s.get("media_type") or "image/png", s["data"])
        elif s.get("url"):
            url = s["url"]
    if not url:
        return None
    return {"type": "image_url", "image_url": {"url": url}}


# ══════════════════════════════════════════════════════════════════════════
# 请求翻译：Anthropic Messages → OpenAI chat
# ══════════════════════════════════════════════════════════════════════════
def messages_to_chat(body):
    """Anthropic /v1/messages 请求体 → (chat 请求体, prompt 字符数)。"""
    msgs = []
    sys = body.get("system")
    if sys:
        msgs.append({"role": "system", "content": _text_of(sys)})

    for m in body.get("messages") or []:
        role = m.get("role") or "user"
        content = m.get("content")
        if isinstance(content, str):
            msgs.append({"role": role, "content": content})
            continue

        texts, images, tool_calls, tool_results = [], [], [], []
        for b in content or []:
            if not isinstance(b, dict):
                texts.append(str(b))
                continue
            t = b.get("type")
            if t == "text":
                texts.append(b.get("text") or "")
            elif t == "image":
                im = _image_block(b)
                if im:
                    images.append(im)
            elif t == "tool_use":
                tool_calls.append({
                    "id": b.get("id") or _uid("call_"),
                    "type": "function",
                    "function": {"name": b.get("name") or "",
                                 "arguments": json.dumps(b.get("input") or {},
                                                         ensure_ascii=False)}})
            elif t == "tool_result":
                tool_results.append({
                    "role": "tool",
                    "tool_call_id": b.get("tool_use_id") or "",
                    "content": _text_of(b.get("content"))})
            # thinking / redacted_thinking / document 等：上游不支持，跳过

        if role == "assistant":
            msg = {"role": "assistant", "content": "".join(texts)}
            if tool_calls:
                msg["tool_calls"] = tool_calls
            if msg["content"] or tool_calls:
                msgs.append(msg)
        else:
            # tool_result 必须紧跟 assistant 的 tool_calls，先于本轮用户文本
            msgs.extend(tool_results)
            if images:
                parts = [{"type": "text", "text": t} for t in texts if t] + images
                msgs.append({"role": "user", "content": parts})
            elif texts and any(texts):
                msgs.append({"role": "user", "content": "".join(texts)})
            elif not tool_results:
                msgs.append({"role": "user", "content": ""})

    chat = {"model": body.get("model"), "messages": msgs,
            "stream": bool(body.get("stream"))}
    if body.get("max_tokens") is not None:
        chat["max_tokens"] = body["max_tokens"]
    for k in ("temperature", "top_p"):
        if body.get(k) is not None:
            chat[k] = body[k]
    if body.get("stop_sequences"):
        chat["stop"] = body["stop_sequences"]

    tools = []
    for t in body.get("tools") or []:
        if not isinstance(t, dict) or not t.get("name"):
            continue           # 内置工具（web_search 等）没有 input_schema，跳过
        tools.append({"type": "function", "function": {
            "name": t.get("name"),
            "description": t.get("description") or "",
            "parameters": t.get("input_schema") or {"type": "object", "properties": {}}}})
    if tools:
        chat["tools"] = tools
        tc = body.get("tool_choice")
        if isinstance(tc, dict):
            if tc.get("type") == "tool" and tc.get("name"):
                chat["tool_choice"] = {"type": "function", "function": {"name": tc["name"]}}
            elif tc.get("type") == "any":
                chat["tool_choice"] = "required"
            elif tc.get("type") == "auto":
                chat["tool_choice"] = "auto"
            elif tc.get("type") == "none":
                chat["tool_choice"] = "none"
        elif isinstance(tc, str):
            chat["tool_choice"] = tc

    return chat, len(json.dumps(msgs, ensure_ascii=False))


# ══════════════════════════════════════════════════════════════════════════
# 请求翻译：OpenAI Responses → OpenAI chat
# ══════════════════════════════════════════════════════════════════════════
def responses_to_chat(body):
    """Responses API 请求体 → (chat 请求体, prompt 字符数)。

    Codex 每轮都会把整段对话重发（store=false），input 里混着 message /
    function_call / function_call_output / reasoning 四类 item：
    前两类能翻，reasoning 直接丢（上游没有对应的加密思考通道）。
    """
    msgs = []
    ins = body.get("instructions")
    if ins:
        msgs.append({"role": "system", "content": _text_of(ins)})

    inp = body.get("input")
    if isinstance(inp, str):
        msgs.append({"role": "user", "content": inp})
    else:
        for it in inp or []:
            if not isinstance(it, dict):
                continue
            t = it.get("type") or ("message" if it.get("role") else "")
            if t == "message":
                role = it.get("role") or "user"
                content = it.get("content")
                if isinstance(content, str):
                    msgs.append({"role": role, "content": content})
                    continue
                texts, images = [], []
                for p in content or []:
                    if not isinstance(p, dict):
                        texts.append(str(p))
                        continue
                    pt = p.get("type")
                    if pt in ("input_text", "output_text", "text"):
                        texts.append(p.get("text") or "")
                    elif pt in ("input_image", "image_url"):
                        im = _image_block(p)
                        if im:
                            images.append(im)
                if images:
                    parts = [{"type": "text", "text": x} for x in texts if x] + images
                    msgs.append({"role": role, "content": parts})
                else:
                    msgs.append({"role": role, "content": "".join(texts)})
            elif t == "function_call":
                tc = {"id": it.get("call_id") or it.get("id") or _uid("call_"),
                      "type": "function",
                      "function": {"name": it.get("name") or "",
                                   "arguments": it.get("arguments") or "{}"}}
                if msgs and msgs[-1].get("role") == "assistant" and msgs[-1].get("tool_calls"):
                    msgs[-1]["tool_calls"].append(tc)
                else:
                    msgs.append({"role": "assistant", "content": "", "tool_calls": [tc]})
            elif t == "function_call_output":
                msgs.append({"role": "tool", "tool_call_id": it.get("call_id") or "",
                             "content": _text_of(it.get("output"))})
            # reasoning / item_reference / web_search_call 等：跳过

    chat = {"model": body.get("model"), "messages": msgs,
            "stream": bool(body.get("stream"))}
    if body.get("max_output_tokens") is not None:
        chat["max_tokens"] = body["max_output_tokens"]
    for k in ("temperature", "top_p"):
        if body.get(k) is not None:
            chat[k] = body[k]

    tools = []
    for t in body.get("tools") or []:
        if not isinstance(t, dict):
            continue
        if t.get("type") not in (None, "function"):
            continue           # built-in tool（web_search / shell …）不翻
        fn = t.get("function") if isinstance(t.get("function"), dict) else t
        name = fn.get("name") or t.get("name")
        if not name:
            continue
        tools.append({"type": "function", "function": {
            "name": name,
            "description": fn.get("description") or "",
            "parameters": fn.get("parameters") or {"type": "object", "properties": {}}}})
    if tools:
        chat["tools"] = tools
        tc = body.get("tool_choice")
        if isinstance(tc, dict):
            if tc.get("type") == "function" and tc.get("name"):
                chat["tool_choice"] = {"type": "function", "function": {"name": tc["name"]}}
            elif tc.get("type") == "function" and isinstance(tc.get("function"), dict):
                chat["tool_choice"] = tc
        elif isinstance(tc, str):
            chat["tool_choice"] = tc

    fmt = ((body.get("text") or {}).get("format") or {})
    if fmt.get("type") == "json_schema" and isinstance(fmt.get("schema"), dict):
        chat["response_format"] = {"type": "json_schema", "json_schema": {
            "name": fmt.get("name") or "output", "schema": fmt["schema"],
            "strict": bool(fmt.get("strict"))}}

    return chat, len(json.dumps(msgs, ensure_ascii=False))


# ══════════════════════════════════════════════════════════════════════════
# 输出翻译骨架：relay 只认 _send / _begin_stream / _write_chunk
# ══════════════════════════════════════════════════════════════════════════
class _Sink:
    """relay 的 handler 替身：三个写出方法翻译，其余属性透传真 handler。"""

    def __init__(self, handler, model, body):
        self.h = handler
        self.model = model
        self.body = body
        self.started = False
        self.buf = ""
        self.done = False
        self.finish_reason = None
        self.usage = None

    # 透传（relay/gate 只用到 headers，保险起见全量代理）
    def __getattr__(self, name):
        return getattr(self.h, name)

    @property
    def headers(self):
        return self.h.headers

    # ── 三个写出方法 ────────────────────────────────────────────────
    def _begin_stream(self, status=200, ctype="text/event-stream; charset=utf-8"):
        if self.started:
            return
        self.started = True
        self.h._begin_stream(status, ctype)
        self._on_start()

    def _write_chunk(self, data):
        if self.done:
            return
        self.buf += data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data)
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            line = line.rstrip("\r")
            if not line:
                continue
            if line.startswith(":"):
                # 排队/重连心跳：原样透传（SSE 注释，各家客户端都忽略但能保住连接）
                try:
                    self.h._write_chunk((line + "\n\n").encode("utf-8"))
                except Exception:
                    raise
                continue
            if not line.startswith("data:"):
                continue          # event: / id: 之类，上游没用到，丢弃
            payload = line[5:].strip()
            if not payload:
                continue
            if payload == "[DONE]":
                self._finish()
                return
            try:
                j = json.loads(payload)
            except Exception:
                continue
            self._on_chunk(j)
        # 粘包尾巴：等到下一个 chunk

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if code != 200:
            self.h._send(code, self.error_body(body), ctype)
            return
        self.h._send(200, self.final_body(body), ctype)

    # ── 各家常量 ────────────────────────────────────────────────────
    def finalize(self):
        """relay 返回后兜底收尾：上游没发 [DONE] 也要把事件流闭合，
        否则客户端会卡在「等 message_stop / response.completed」上。"""
        if self.started and not self.done:
            self._finish()

    def _prompt_tokens(self):
        return max(1, self.prompt_chars // 4)

    def _out_tokens(self):
        u = self.usage or {}
        n = u.get("completion_tokens")
        if isinstance(n, int) and n > 0:
            return n
        return max(0, self.text_chars // 4)

    def error_body(self, body):
        raise NotImplementedError

    def final_body(self, out):
        raise NotImplementedError

    def _on_start(self):
        raise NotImplementedError

    def _on_chunk(self, j):
        raise NotImplementedError

    def _finish(self):
        raise NotImplementedError


# ══════════════════════════════════════════════════════════════════════════
# Anthropic Messages 输出
# ══════════════════════════════════════════════════════════════════════════
class AnthropicSink(_Sink):
    def __init__(self, handler, model, body, prompt_chars):
        super().__init__(handler, model, body)
        self.prompt_chars = prompt_chars
        self.text_chars = 0
        self.msg_id = _uid("msg_")
        self.blocks = []          # [{kind, index, open}]
        self.cur = None           # 当前打开的 block
        self.tools = {}           # openai tool index → {id, name, args, index, opened}
        self.n_blocks = 0

    # ── 事件写出 ────────────────────────────────────────────────────
    def _emit(self, ev):
        data = json.dumps(ev, ensure_ascii=False)
        self.h._write_chunk(("event: %s\ndata: %s\n\n" % (ev["type"], data)).encode("utf-8"))

    def _on_start(self):
        self._emit({"type": "message_start", "message": {
            "id": self.msg_id, "type": "message", "role": "assistant",
            "model": self.model, "content": [], "stop_reason": None,
            "stop_sequence": None,
            "usage": {"input_tokens": self._prompt_tokens(), "output_tokens": 0}}})

    def _open_block(self, kind, **kw):
        self._close_block()
        idx = self.n_blocks
        self.n_blocks += 1
        block = {"kind": kind, "index": idx}
        self.cur = block
        self._emit({"type": "content_block_start", "index": idx, "content_block": kw})

    def _close_block(self):
        if self.cur is None:
            return
        self._emit({"type": "content_block_stop", "index": self.cur["index"]})
        self.cur = None

    def _text(self, s):
        if not s:
            return
        if not self.cur or self.cur["kind"] != "text":
            self._open_block("text", type="text", text="")
        self.text_chars += len(s)
        self._emit({"type": "content_block_delta", "index": self.cur["index"],
                    "delta": {"type": "text_delta", "text": s}})

    def _tool(self, tc):
        i = tc.get("index")
        i = 0 if i is None else i
        fn = tc.get("function") or {}
        t = self.tools.setdefault(i, {"id": "", "name": "", "index": None})
        if tc.get("id"):
            t["id"] = tc["id"]
        if fn.get("name"):
            t["name"] += fn["name"]
        # 名字凑齐才开块：tool_use 的 name 必须在 content_block_start 里给全
        if t["index"] is None and t["name"]:
            self._open_block("tool", type="tool_use",
                             id=t["id"] or _uid("toolu_"), name=t["name"], input={})
            t["index"] = self.cur["index"]
        if t["index"] is not None and fn.get("arguments"):
            self._emit({"type": "content_block_delta", "index": t["index"],
                        "delta": {"type": "input_json_delta",
                                  "partial_json": fn["arguments"]}})

    def _on_chunk(self, j):
        if isinstance(j.get("usage"), dict) and (j["usage"].get("total_tokens") or 0) > 0:
            self.usage = j["usage"]
        if j.get("error"):
            self._emit({"type": "error", "error": {
                "type": "api_error",
                "message": str((j.get("error") or {}).get("message") or j["error"])}})
            self.done = True
            return
        for ch in j.get("choices") or []:
            d = ch.get("delta") or {}
            if d.get("content"):
                self._text(d["content"])
            for tc in d.get("tool_calls") or []:
                self._tool(tc)
            if ch.get("finish_reason"):
                self.finish_reason = ch["finish_reason"]

    def _finish(self):
        if self.done:
            return
        self.done = True
        self._close_block()
        self._emit({"type": "message_delta",
                    "delta": {"stop_reason": _ANTHROPIC_STOP.get(self.finish_reason or "stop",
                                                                 "end_turn"),
                              "stop_sequence": None},
                    "usage": {"output_tokens": self._out_tokens()}})
        self._emit({"type": "message_stop"})

    # ── 非流式 ──────────────────────────────────────────────────────
    def final_body(self, out):
        ch = ((out.get("choices") or [{}])[0]) or {}
        msg = ch.get("message") or {}
        content = []
        text = msg.get("content")
        if text:
            content.append({"type": "text", "text": text})
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except Exception:
                args = {"_raw": fn.get("arguments") or ""}
            content.append({"type": "tool_use", "id": tc.get("id") or _uid("toolu_"),
                            "name": fn.get("name") or "", "input": args})
        stop = ch.get("finish_reason") or ("tool_use" if msg.get("tool_calls") else "stop")
        u = out.get("usage") or {}
        out_tok = u.get("completion_tokens")
        if not isinstance(out_tok, int) or out_tok <= 0:
            out_tok = max(1, len(text or "") // 4) if text else 0
        return {"id": self.msg_id, "type": "message", "role": "assistant",
                "model": self.model, "content": content,
                "stop_reason": _ANTHROPIC_STOP.get(stop, "end_turn"),
                "stop_sequence": None,
                "usage": {"input_tokens": u.get("prompt_tokens") or self._prompt_tokens(),
                          "output_tokens": out_tok}}

    def error_body(self, body):
        err = (body or {}).get("error") or {}
        if isinstance(err, str):
            err = {"message": err}
        msg = str(err.get("message") or "上游错误")[:400]
        # 400 参数错给 invalid_request_error；其余按服务端错误
        typ = "invalid_request_error" if "invalid_request" in str(err.get("type")) else "api_error"
        return {"type": "error", "error": {"type": typ, "message": msg}}


# ══════════════════════════════════════════════════════════════════════════
# OpenAI Responses 输出（Codex）
# ══════════════════════════════════════════════════════════════════════════
class ResponsesSink(_Sink):
    def __init__(self, handler, model, body, prompt_chars):
        super().__init__(handler, model, body)
        self.prompt_chars = prompt_chars
        self.text_chars = 0
        self.resp_id = _uid("resp_")
        self.created_at = int(time.time())
        self.seq = 0
        self.items = []           # 已完成的 output item
        self.text_item = None     # {id, index, text, opened}
        self.tools = {}           # openai tool index → {id, call_id, name, args, output_index}
        self.next_index = 0

    def _emit(self, ev):
        self.seq += 1
        ev["sequence_number"] = self.seq
        self.h._write_chunk(("event: %s\ndata: %s\n\n"
                             % (ev["type"], json.dumps(ev, ensure_ascii=False))).encode("utf-8"))

    def _resp_obj(self, status, output=None, usage=None):
        o = {"id": self.resp_id, "object": "response", "created_at": self.created_at,
             "status": status, "model": self.model, "output": output or [],
             "parallel_tool_calls": True, "tool_choice": "auto", "tools": []}
        if usage:
            o["usage"] = usage
        return o

    def _on_start(self):
        self._emit({"type": "response.created",
                    "response": self._resp_obj("in_progress")})
        self._emit({"type": "response.in_progress",
                    "response": self._resp_obj("in_progress")})

    def _open_text(self):
        if self.text_item and self.text_item["opened"]:
            return
        idx = self.next_index
        self.next_index += 1
        self.text_item = {"id": _uid("msg_"), "index": idx, "text": "", "opened": True}
        self._emit({"type": "response.output_item.added", "output_index": idx,
                    "item": {"id": self.text_item["id"], "type": "message",
                             "status": "in_progress", "role": "assistant", "content": []}})
        self._emit({"type": "response.content_part.added", "item_id": self.text_item["id"],
                    "output_index": idx, "content_index": 0,
                    "part": {"type": "output_text", "text": "", "annotations": []}})

    def _text(self, s):
        if not s:
            return
        self._open_text()
        self.text_chars += len(s)
        self.text_item["text"] += s
        self._emit({"type": "response.output_text.delta",
                    "item_id": self.text_item["id"], "output_index": self.text_item["index"],
                    "content_index": 0, "delta": s})

    def _close_text(self):
        t = self.text_item
        if not t or not t["opened"]:
            return
        self._emit({"type": "response.output_text.done", "item_id": t["id"],
                    "output_index": t["index"], "content_index": 0, "text": t["text"]})
        part = {"type": "output_text", "text": t["text"], "annotations": []}
        self._emit({"type": "response.content_part.done", "item_id": t["id"],
                    "output_index": t["index"], "content_index": 0, "part": part})
        item = {"id": t["id"], "type": "message", "status": "completed",
                "role": "assistant", "content": [part]}
        self._emit({"type": "response.output_item.done",
                    "output_index": t["index"], "item": item})
        self.items.append(item)
        t["opened"] = False

    def _tool(self, tc):
        i = tc.get("index")
        i = 0 if i is None else i
        fn = tc.get("function") or {}
        t = self.tools.get(i)
        if t is None:
            t = {"id": _uid("fc_"), "call_id": tc.get("id") or _uid("call_"),
                 "name": "", "args": "", "index": self.next_index, "opened": False}
            self.tools[i] = t
            self.next_index += 1
        if tc.get("id"):
            t["call_id"] = tc["id"]
        if fn.get("name"):
            t["name"] += fn["name"]
        if not t["opened"]:
            self._close_text()
            t["opened"] = True
            self._emit({"type": "response.output_item.added", "output_index": t["index"],
                        "item": {"id": t["id"], "type": "function_call", "status": "in_progress",
                                 "call_id": t["call_id"], "name": t["name"], "arguments": ""}})
        if fn.get("arguments"):
            t["args"] += fn["arguments"]
            self._emit({"type": "response.function_call_arguments.delta",
                        "item_id": t["id"], "output_index": t["index"],
                        "delta": fn["arguments"]})

    def _close_tool(self, t):
        if not t.get("opened") or t.get("closed"):
            return
        t["closed"] = True
        self._emit({"type": "response.function_call_arguments.done",
                    "item_id": t["id"], "output_index": t["index"], "arguments": t["args"]})
        item = {"id": t["id"], "type": "function_call", "status": "completed",
                "call_id": t["call_id"], "name": t["name"], "arguments": t["args"]}
        self._emit({"type": "response.output_item.done",
                    "output_index": t["index"], "item": item})
        self.items.append(item)

    def _on_chunk(self, j):
        if isinstance(j.get("usage"), dict) and (j["usage"].get("total_tokens") or 0) > 0:
            self.usage = j["usage"]
        if j.get("error"):
            err = j.get("error") or {}
            msg = str(err.get("message") if isinstance(err, dict) else err)
            self._emit({"type": "error", "code": "upstream_error", "message": msg[:400],
                        "param": None})
            self._emit({"type": "response.failed",
                        "response": self._resp_obj("failed", self.items)})
            self.done = True
            return
        for ch in j.get("choices") or []:
            d = ch.get("delta") or {}
            if d.get("content"):
                self._text(d["content"])
            for tc in d.get("tool_calls") or []:
                self._tool(tc)
            if ch.get("finish_reason"):
                self.finish_reason = ch["finish_reason"]

    def _finish(self):
        if self.done:
            return
        self.done = True
        self._close_text()
        for i in sorted(self.tools):
            self._close_tool(self.tools[i])
        u = self.usage or {}
        out_tok = u.get("completion_tokens")
        if not isinstance(out_tok, int) or out_tok <= 0:
            out_tok = max(0, self.text_chars // 4)
        in_tok = u.get("prompt_tokens") or self._prompt_tokens()
        usage = {"input_tokens": in_tok, "input_tokens_details": {"cached_tokens": 0},
                 "output_tokens": out_tok, "output_tokens_details": {"reasoning_tokens": 0},
                 "total_tokens": in_tok + out_tok}
        self._emit({"type": "response.completed",
                    "response": self._resp_obj("completed", self.items, usage)})

    # ── 非流式 ──────────────────────────────────────────────────────
    def final_body(self, out):
        ch = ((out.get("choices") or [{}])[0]) or {}
        msg = ch.get("message") or {}
        items = []
        if msg.get("content"):
            items.append({"id": _uid("msg_"), "type": "message", "status": "completed",
                          "role": "assistant",
                          "content": [{"type": "output_text", "text": msg["content"],
                                       "annotations": []}]})
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            items.append({"id": _uid("fc_"), "type": "function_call", "status": "completed",
                          "call_id": tc.get("id") or _uid("call_"),
                          "name": fn.get("name") or "",
                          "arguments": fn.get("arguments") or "{}"})
        u = out.get("usage") or {}
        in_tok = u.get("prompt_tokens") or self._prompt_tokens()
        out_tok = u.get("completion_tokens") or max(0, len(msg.get("content") or "") // 4)
        return {"id": self.resp_id, "object": "response", "created_at": self.created_at,
                "status": "completed", "model": self.model, "output": items,
                "parallel_tool_calls": True,
                "usage": {"input_tokens": in_tok, "input_tokens_details": {"cached_tokens": 0},
                          "output_tokens": out_tok,
                          "output_tokens_details": {"reasoning_tokens": 0},
                          "total_tokens": in_tok + out_tok}}

    def error_body(self, body):
        err = (body or {}).get("error") or {}
        if isinstance(err, str):
            err = {"message": err}
        return {"error": {"message": str(err.get("message") or "上游错误")[:400],
                          "type": str(err.get("type") or "api_error"),
                          "param": None,
                          "code": str(err.get("code") or "upstream_error")}}


# ══════════════════════════════════════════════════════════════════════════
# 路由入口
# ══════════════════════════════════════════════════════════════════════════
class _GateShim:
    """gate() 的错误体是 OpenAI 形状，这里换成本家格式（状态码不变）。"""

    def __init__(self, handler, sink_cls):
        self.h = handler
        self.sink_cls = sink_cls

    @property
    def headers(self):
        return self.h.headers

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        dummy = self.sink_cls(self.h, "", {}, 0)
        dummy.prompt_chars = 0
        self.h._send(code, dummy.error_body(body), ctype)


def _run(handler, body, sink_cls, to_chat):
    import openai_proxy as ox
    if not ox.gate(_GateShim(handler, sink_cls)):
        return
    try:
        chat, prompt_chars = to_chat(body)
    except Exception as e:
        sink = sink_cls(handler, str(body.get("model") or ""), body, 0)
        handler._send(400, sink.error_body({"error": {
            "message": "请求体解析失败：%s" % str(e)[:160],
            "type": "invalid_request_error"}}))
        return
    # 2026-12-22：缺 model 时不再默认 ds-flash，保持空串交给 relay——
    # 无前缀 model 统一 400 提示加前缀（CodeArts 不再是默认上游兜底）。
    model = str(body.get("model") or chat.get("model") or "")
    chat["model"] = model
    sink = sink_cls(handler, model, body, prompt_chars)
    try:
        ox.relay(sink, chat)
    except ox.UpstreamError as e:
        if sink.started or sink.done:
            sink.finalize()
            return
        handler._send(e.status, sink.error_body({"error": {
            "message": ox._client_err_msg(e.status, e.message)}}))
    except Exception as e:
        if sink.started or sink.done:
            sink.finalize()
            return
        handler._send(502, sink.error_body({"error": {
            "message": ox._client_err_msg(502, str(e))[:200]}}))
    else:
        sink.finalize()


def messages(handler, body):
    """POST /v1/messages —— Anthropic Messages API。"""
    _run(handler, body, AnthropicSink, messages_to_chat)


def count_tokens(handler, body):
    """POST /v1/messages/count_tokens —— Claude Code 会用来估上下文占用。

    真数是上游 tokenizer 说了算，本地拿不到；按「字符数 / 4」给个量级估计，
    足够让客户端判断要不要压缩历史，不接反而会多一次 404。
    """
    import openai_proxy as ox
    if not ox.gate(_GateShim(handler, AnthropicSink)):
        return
    try:
        _, n = messages_to_chat(body)
    except Exception:
        n = 0
    handler._send(200, {"input_tokens": max(1, n // 4)})


def responses(handler, body):
    """POST /v1/responses —— OpenAI Responses API（Codex CLI）。"""
    _run(handler, body, ResponsesSink, responses_to_chat)
