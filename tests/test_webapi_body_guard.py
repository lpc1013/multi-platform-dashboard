# -*- coding: utf-8 -*-
"""webapi 请求体健壮性回归（2026-12-22 加固）。

背景：所有 POST 路由都按 dict 取字段（body.get(...).strip()），但 JSON 合法时
body 也可能是 list / str / number / null；字段也可能是数字等非字符串。
旧行为 → AttributeError → HTTP 500 + 内部异常串（"'int' object has no attribute 'strip'"）
泄露给调用方。加固后：
  · 非对象 body → 视为空对象，由各路由必填校验给出准确提示（不再 500）
  · 字段取值走 _s()：falsy → 默认值，其余 str() 后 strip（语义与原 `or ""` 等价）

⚠ 测试不触碰真实凭据文件：CRED_FILES 用 patch.dict 指向临时目录。
"""
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

# registry 在导入时读 sys.argv[1] 当端口（pytest 命令行会把它误当端口 → ValueError）
_orig_argv = list(sys.argv)
sys.argv = [sys.argv[0]] or ["pytest"]
try:
    import webapi  # noqa: E402
finally:
    sys.argv = _orig_argv


class SafeStrTest(unittest.TestCase):
    def test_falsy_returns_default(self):
        for v in (None, "", 0, False, [], {}):
            self.assertEqual(webapi._s(v), "", "falsy %r 应回落默认值" % (v,))
        self.assertEqual(webapi._s(None, "zai"), "zai")

    def test_non_string_is_coerced_and_stripped(self):
        self.assertEqual(webapi._s(123), "123")
        self.assertEqual(webapi._s(1.5), "1.5")
        self.assertEqual(webapi._s("  ab  "), "ab")

    def test_matches_legacy_or_empty_semantics(self):
        """与原 `(body.get(k) or "").strip()` 在字符串/None 上等价。"""
        for v in (None, "", "  x ", "abc"):
            self.assertEqual(webapi._s(v), (v or "").strip())


class PostBodyGuardTest(unittest.TestCase):
    """do_POST 收到非对象 JSON body / 非字符串字段时不得 500。"""

    def _run_post(self, raw_body, path="/api/account/rename"):
        """用最小 Handler 替身跑 do_POST，返回 (status, payload)。"""
        sent = {}

        class _Fake(webapi.Handler):
            def __init__(self):
                self.path = path
                self.headers = {"Content-Length": str(len(raw_body))}
                self.rfile = io.BytesIO(raw_body)
                self.wfile = io.BytesIO()

            def _guard(self):
                return True

            def _send(self, code, body, ctype="application/json; charset=utf-8"):
                sent["code"] = code
                sent["body"] = body

        _Fake().do_POST()
        return sent.get("code"), sent.get("body")

    def test_array_body_does_not_500(self):
        code, body = self._run_post(b"[1,2]")
        self.assertEqual(code, 200, "非对象 body 应走业务校验而非 500：%r" % (body,))
        self.assertFalse(body.get("ok"))
        self.assertIn("备注名", body.get("msg", ""))

    def test_string_body_does_not_500(self):
        code, body = self._run_post(b'"hello"')
        self.assertEqual(code, 200)
        self.assertFalse(body.get("ok"))

    def test_null_body_does_not_500(self):
        code, body = self._run_post(b"null")
        self.assertEqual(code, 200)
        self.assertFalse(body.get("ok"))

    def test_non_string_name_field_does_not_500(self):
        """name 传数字：旧代码 AttributeError → 500；加固后应正常走业务校验。"""
        with tempfile.TemporaryDirectory() as td:
            cred = os.path.join(td, "minimax.json")
            with open(cred, "w", encoding="utf-8") as fh:
                json.dump({}, fh)
            payload = json.dumps({"platform": "minimax", "name": 123,
                                  "new_name": "newname"}).encode("utf-8")
            with mock.patch.dict(webapi.CRED_FILES, {"minimax": cred}):
                code, body = self._run_post(payload)
        self.assertEqual(code, 200, "非字符串字段不得 500：%r" % (body,))
        self.assertFalse(body.get("ok"))
        self.assertIn("未找到", body.get("msg", ""))

    def test_valid_body_still_works(self):
        with tempfile.TemporaryDirectory() as td:
            cred = os.path.join(td, "minimax.json")
            with open(cred, "w", encoding="utf-8") as fh:
                json.dump({}, fh)
            payload = json.dumps({"platform": "minimax", "name": "不存在",
                                  "new_name": "x"}).encode("utf-8")
            with mock.patch.dict(webapi.CRED_FILES, {"minimax": cred}):
                code, body = self._run_post(payload)
        self.assertEqual(code, 200)
        self.assertFalse(body.get("ok"))
        self.assertIn("未找到", body.get("msg", ""))


if __name__ == "__main__":
    unittest.main()
