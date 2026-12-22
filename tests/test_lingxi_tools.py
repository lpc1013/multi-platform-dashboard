# -*- coding: utf-8 -*-
"""灵犀反代「AIError 误冷却」回归测试（2026-12-21 实测修复）。

根因（本机实测，2026-12-21）：
  灵犀 agent-runtime 的 tools 对形状极敏感，以下任一都会让上游**首帧回 HTTP 200
  + {"code":"AIError","message":"AI服务异常"}**（不扣费、不解释）：
    ① tools[].function.parameters 缺失 / null / 非 dict / type!="object"
    ② parameters 缺 properties（或不是 dict）
    ③ 工具名重复（同名两份）
    ④ 工具名 / description 为空
  旧行为：这个 AIError 被当成**账号级错误** → _pool_cool 冷却该号 60s，日志刷
  「账号 xxx 冷却 60s（灵犀上游错误 200：AIError AI服务异常）」，表现为
  「灵犀动不动就冷却」，而账号本身一直是好的（实测连续 25 次直连全成功）。

修复：
  · _sanitize_tools()：把上述形态清洗成合法 schema（不删工具，只补齐/去重）；
  · 重名时 _apply_tool_remap() 同步改写历史 tool_calls 里的函数名；
  · _classify / LingxiError 带 kind="request"：请求体类错误不冷却账号、不换号；
  · _open_pool / _open_dsflash_pool 遇到 kind=request 直接透传 400。

运行：python -m pytest tests/test_lingxi_tools.py -q
"""
import os
import sys
import unittest

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)
sys.argv = [sys.argv[0]]          # 清掉 pytest 参数（server.py 会把 argv[1] 当端口）

import platforms.lingxi as lx      # noqa: E402


def _T(name, params="OMIT", desc="d"):
    fn = {"name": name}
    if desc is not None:
        fn["description"] = desc
    if params != "OMIT":
        fn["parameters"] = params
    return {"type": "function", "function": fn}


class TestSanitizeTools(unittest.TestCase):
    def test_missing_parameters_normalized(self):
        """parameters 缺失 → 补 {"type":"object","properties":{}}（实测触发 AIError）。"""
        out, _ = lx._sanitize_tools([_T("f", "OMIT")])
        self.assertEqual(len(out), 1)
        p = out[0]["function"]["parameters"]
        self.assertEqual(p["type"], "object")
        self.assertEqual(p["properties"], {})

    def test_null_parameters_normalized(self):
        out, _ = lx._sanitize_tools([_T("f", None)])
        self.assertEqual(out[0]["function"]["parameters"],
                         {"type": "object", "properties": {}})

    def test_non_dict_parameters_normalized(self):
        out, _ = lx._sanitize_tools([_T("f", "string")])
        p = out[0]["function"]["parameters"]
        self.assertEqual(p["type"], "object")
        self.assertIsInstance(p["properties"], dict)

    def test_type_only_gets_properties(self):
        """parameters 只有 type=object、没有 properties → 补 properties（实测 AIError）。"""
        out, _ = lx._sanitize_tools([_T("f", {"type": "object"})])
        self.assertEqual(out[0]["function"]["parameters"]["properties"], {})

    def test_existing_properties_preserved(self):
        params = {"type": "object",
                  "properties": {"path": {"type": "string"}},
                  "required": ["path"]}
        out, _ = lx._sanitize_tools([_T("read_file", params)])
        p = out[0]["function"]["parameters"]
        self.assertEqual(p["properties"], {"path": {"type": "string"}})
        self.assertEqual(p["required"], ["path"])

    def test_bad_required_dropped(self):
        out, _ = lx._sanitize_tools(
            [_T("f", {"type": "object", "properties": {}, "required": "bad"})])
        self.assertNotIn("required", out[0]["function"]["parameters"])

    def test_duplicate_names_disambiguated(self):
        """同名两份 → f / f_2（实测 AIError）；并返回重映射表。"""
        out, remap = lx._sanitize_tools(
            [_T("f", {"type": "object", "properties": {}}),
             _T("f", {"type": "object", "properties": {}})])
        self.assertEqual([t["function"]["name"] for t in out], ["f", "f_2"])
        self.assertEqual(remap["f"], ["f", "f_2"])

    def test_case_different_not_duplicate(self):
        out, _ = lx._sanitize_tools(
            [_T("F", {"type": "object", "properties": {}}),
             _T("f", {"type": "object", "properties": {}})])
        self.assertEqual([t["function"]["name"] for t in out], ["F", "f"])

    def test_empty_name_dropped(self):
        out, remap = lx._sanitize_tools(
            [_T("", {"type": "object", "properties": {}}), _T("ok")])
        self.assertEqual([t["function"]["name"] for t in out], ["ok"])
        self.assertNotIn("", remap)

    def test_non_dict_entries_ignored(self):
        out, _ = lx._sanitize_tools([None, "junk", 42, _T("ok")])
        self.assertEqual(len(out), 1)

    def test_description_optional(self):
        out, _ = lx._sanitize_tools([_T("f", desc=None)])
        self.assertEqual(out[0]["function"]["name"], "f")
        self.assertNotIn("description", out[0]["function"])

    def test_strict_preserved(self):
        t = _T("f", {"type": "object", "properties": {}})
        t["function"]["strict"] = True
        out, _ = lx._sanitize_tools([t])
        self.assertTrue(out[0]["function"]["strict"])


class TestToolRemapHistory(unittest.TestCase):
    def test_history_tool_name_remapped(self):
        """重名消歧后，历史 assistant.tool_calls 的函数名要同步改，别对不上。"""
        msgs = [{"role": "assistant", "content": "",
                 "tool_calls": [{"id": "c1", "type": "function",
                                 "function": {"name": "f", "arguments": "{}"}},
                                {"id": "c2", "type": "function",
                                 "function": {"name": "f", "arguments": "{}"}}]}]
        out = lx._apply_tool_remap(msgs, {"f": ["f", "f_2"]})
        names = [tc["function"]["name"] for tc in out[0]["tool_calls"]]
        self.assertEqual(names, ["f", "f_2"])

    def test_no_dup_no_change(self):
        msgs = [{"role": "assistant", "content": "",
                 "tool_calls": [{"id": "c1", "type": "function",
                                 "function": {"name": "g", "arguments": "{}"}}]}]
        out = lx._apply_tool_remap(msgs, {"f": ["f", "f_2"], "g": ["g"]})
        self.assertEqual(out[0]["tool_calls"][0]["function"]["name"], "g")


class TestBuildBodyUsesSanitize(unittest.TestCase):
    def test_build_body_sanitizes(self):
        body = lx._build_body(
            {"messages": [{"role": "user", "content": "hi"}],
             "tools": [_T("f", "OMIT"), _T("f", "OMIT")]}, "deepseek-v4.1-flash-1214")
        names = [t["function"]["name"] for t in body["tools"]]
        self.assertEqual(names, ["f", "f_2"])
        self.assertEqual(body["tools"][0]["function"]["parameters"]["properties"], {})

    def test_build_body_no_tools_omits_key(self):
        body = lx._build_body({"messages": [{"role": "user", "content": "hi"}]},
                              "m")
        self.assertNotIn("tools", body)


class TestRequestKindError(unittest.TestCase):
    def test_request_kind_attribute(self):
        e = lx.LingxiError(400, "参数错误", kind="request")
        self.assertEqual(e.kind, "request")
        self.assertEqual(e.status, 400)

    def test_default_kind_account(self):
        e = lx.LingxiError(502, "boom")
        self.assertEqual(e.kind, "account")

    def test_classify_invalid_argument_is_400(self):
        """InvalidArgument → HTTP 400，且调用方按 kind=request 透传（不冷却账号）。"""
        st, msg = lx._classify(400, '{"code":"InvalidArgument","message":"参数错误"}')
        self.assertEqual(st, 400)


class TestSchemaFlatten(unittest.TestCase):
    """schema 关键字压平（2026-12-22 实测根因，勿回退）。

    实测：``anyOf`` / ``oneOf`` / ``allOf`` / ``const`` / ``$ref`` / ``type`` 数组，
    以及任意节点缺 ``type``（只有 description、只有 enum），都会让灵犀首帧回
    ``AIError AI服务异常``（不扣费）；压平后全部 ``Success``。
    """

    def _flat(self, schema):
        return lx._flatten_schema(schema, 1)

    def test_anyof_collapsed_to_single_branch(self):
        out = self._flat({"anyOf": [{"type": "string"}, {"type": "number"}]})
        self.assertIn(out.get("type"), ("string", "number"))
        self.assertNotIn("anyOf", out)

    def test_anyof_prefers_object_branch(self):
        out = self._flat({"anyOf": [
            {"type": "string"},
            {"type": "object", "properties": {"k": {"type": "string"}}}]})
        self.assertEqual(out.get("type"), "object")
        self.assertIn("k", out["properties"])

    def test_oneof_and_nullable(self):
        out = self._flat({"oneOf": [{"type": "null"}, {"type": "array", "items": {"type": "string"}}]})
        self.assertEqual(out.get("type"), "array")
        self.assertEqual(out["items"].get("type"), "string")

    def test_const_becomes_enum(self):
        out = self._flat({"const": "fixed"})
        self.assertEqual(out.get("enum"), ["fixed"])
        self.assertIn(out.get("type"), ("string",))

    def test_ref_resolved_or_dropped(self):
        out = self._flat({"$ref": "#/definitions/X"})
        self.assertNotIn("$ref", out)
        self.assertTrue(out.get("type"))

    def test_type_array_takes_non_null(self):
        out = self._flat({"type": ["string", "null"]})
        self.assertEqual(out["type"], "string")

    def test_missing_type_inferred(self):
        self.assertTrue(self._flat({"description": "only desc"}).get("type"))
        self.assertTrue(self._flat({"enum": ["x", "y"]}).get("type"))
        self.assertTrue(self._flat({}).get("type"))

    def test_nested_properties_flattened(self):
        out = self._flat({"type": "object", "properties": {
            "o": {"type": "object", "properties": {
                "in": {"oneOf": [{"type": "string"}, {"type": "number"}]}}}}})
        inner = out["properties"]["o"]["properties"]["in"]
        self.assertNotIn("oneOf", inner)
        self.assertTrue(inner.get("type"))

    def test_allof_merged(self):
        out = self._flat({"allOf": [
            {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
            {"type": "object", "properties": {"b": {"type": "integer"}}}]})
        self.assertEqual(out.get("type"), "object")
        self.assertIn("a", out["properties"]); self.assertIn("b", out["properties"])

    def test_sanitize_tools_flattens_real_client_schema(self):
        # WorkBuddy/MCP 常见：嵌套 anyOf + const
        tools = [_T("search", {"type": "object", "properties": {
            "query": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "mode": {"const": "fast"}}})]
        out, _ = lx._sanitize_tools(tools)
        props = out[0]["function"]["parameters"]["properties"]
        self.assertNotIn("anyOf", props["query"])
        self.assertNotIn("const", props["mode"])
        self.assertTrue(props["query"].get("type"))
        self.assertTrue(props["mode"].get("type"))


if __name__ == "__main__":
    unittest.main()
