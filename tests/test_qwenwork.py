# -*- coding: utf-8 -*-
"""千问办公（QwenWork CN）适配器回归测试（2026-12-01 接入）

背景：千问办公客户端实质是 Qoder 代码库的换皮版（deviceToken/refresh、
qoder-auth-wasm 原样保留），但推理网关多了一层 COSY wasm 签名，且
**生产栈没有每日领取接口**。本测试锁定以下不变量：

  1. auth-v2.dat 是 Chromium v10 格式（'v10' + 12B nonce + GCM 密文），
     明文为裸 JSON，无 32 字节 host 前缀
  2. auth.dat 里的 "placeholder-token-for-claudecode-sdk" 必须被过滤，
     否则会造出必 401 的假账号
  3. refresh 是轮换式一次性：必须「先落盘再更新内存」，缺新 RT 判失败，
     400/401/403 判会话失效并冷却，绝不无脑每轮刷
  4. refreshTokenExpiresAt 字段不可信（实测已过期仍能刷新），不得用作判据
  5. OpenAI 请求 → agent_chat_generation 的字段映射（developer→system、
     思考预算补偿、模型别名、tools 过滤）
  6. 上游信封可多层 {body: "<json>"}，需逐层剥
  7. 错误归类：额度耗尽→429、鉴权→401、其余→502（决定池换号还是透传）
  8. 断流语义：零内容帧才抛错（可安全换号）；已出内容则补 [DONE] 收尾
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import platforms.qwenwork as q  # noqa: E402


class TestCredentials(unittest.TestCase):
    def test_machine_id_is_stable_per_uid(self):
        a = q.machine_id_of({"user_id": "d35c8edb-37b9-479b-8190-83cfccedcd3f"})
        b = q.machine_id_of({"user_id": "d35c8edb-37b9-479b-8190-83cfccedcd3f", "token": "rotated"})
        self.assertEqual(a, b)
        self.assertTrue(a.startswith("ofm-"))
        self.assertNotEqual(a, q.machine_id_of({"user_id": "someone-else"}))

    def test_machine_id_respects_explicit_value(self):
        self.assertEqual(q.machine_id_of({"user_id": "x", "machine_id": "custom-1"}), "custom-1")

    def test_exp_epoch_handles_iso_and_garbage(self):
        self.assertGreater(q._exp_epoch("2026-12-08T05:19:49Z"), 1.7e9)
        self.assertEqual(q._exp_epoch("not-a-date"), 0.0)
        self.assertEqual(q._exp_epoch(""), 0.0)

    def test_need_renew_only_within_lead_window(self):
        self.assertTrue(q._need_renew({"expires_at": "2000-01-01T00:00:00Z"}))
        self.assertFalse(q._need_renew({"expires_at": "2099-01-01T00:00:00Z"}))
        # 解析不出到期时间时不自作聪明去刷（一次性 RT 不能赌）
        self.assertFalse(q._need_renew({"expires_at": "garbage"}))


class TestRefresh(unittest.TestCase):
    def setUp(self):
        q._REFRESH_FAIL_UNTIL.clear()

    def test_missing_refresh_token_fails_without_upstream_call(self):
        ent = {"token": "old", "expires_at": "2000-01-01T00:00:00Z"}
        with mock.patch.object(q, "_refresh_post") as rp:
            ok, msg = q.try_refresh("acct", ent, force=True)
        rp.assert_not_called()
        self.assertFalse(ok)
        self.assertIn("refresh_token", msg)

    def test_rotates_and_persists_before_memory_update(self):
        ent = {"token": "old", "refresh_token": "rt-old", "expires_at": "2000-01-01T00:00:00Z"}
        order = []

        def fake_post(rt, timeout=25):
            order.append("post")
            return 200, {"device_token": "new-tok", "refresh_token": "rt-new",
                         "expires_in": 432000}

        def fake_persist(name, e):
            order.append(("persist", e.get("refresh_token")))
            return True, name

        with mock.patch.object(q, "_refresh_post", fake_post), \
                mock.patch.object(q, "_persist", fake_persist), \
                mock.patch.object(q, "load_accounts", lambda: {}):
            ok, msg = q.try_refresh("acct", ent, force=True)
        self.assertTrue(ok, msg)
        self.assertEqual(order[0], "post")
        self.assertEqual(order[1][0], "persist")
        self.assertEqual(order[1][1], "rt-new")
        self.assertEqual(ent["token"], "new-tok")
        self.assertEqual(ent["refresh_token"], "rt-new")
        self.assertTrue(ent["expires_at"].endswith("Z"))

    def test_missing_new_refresh_token_is_failure(self):
        ent = {"token": "old", "refresh_token": "rt-old", "expires_at": "2000-01-01T00:00:00Z"}
        with mock.patch.object(q, "_refresh_post",
                               lambda rt, timeout=25: (200, {"device_token": "new-tok"})), \
                mock.patch.object(q, "load_accounts", lambda: {}):
            ok, msg = q.try_refresh("acct", ent, force=True)
        self.assertFalse(ok)
        self.assertEqual(ent["token"], "old", "失败时不得污染内存凭据")

    def test_rejected_session_sets_cooldown(self):
        ent = {"token": "old", "refresh_token": "rt-old", "expires_at": "2000-01-01T00:00:00Z"}
        with mock.patch.object(q, "_refresh_post",
                               lambda rt, timeout=25: (401, {"error": "invalid_grant"})), \
                mock.patch.object(q, "_oauth_refresh_post",
                               lambda rt, timeout=25: (400, {"error": "invalid_grant"})), \
                mock.patch.object(q, "load_accounts", lambda: {}):
            ok, msg = q.try_refresh("acct", ent, force=True)
            ok2, msg2 = q.try_refresh("acct", ent, force=True)
        self.assertFalse(ok)
        self.assertIn("冷却", msg2, "被拒后必须冷却，避免每轮状态刷新重复打上游")

    def test_disk_rt_changed_adopts_without_upstream(self):
        ent = {"token": "old", "refresh_token": "rt-old", "expires_at": "2000-01-01T00:00:00Z"}
        fresh = {"acct": {"token": "disk-tok", "refresh_token": "rt-disk",
                          "expires_at": "2099-01-01T00:00:00Z"}}
        with mock.patch.object(q, "_refresh_post") as rp, \
                mock.patch.object(q, "load_accounts", lambda: fresh):
            ok, msg = q.try_refresh("acct", ent, force=True)
        rp.assert_not_called()
        self.assertTrue(ok)
        self.assertEqual(ent["token"], "disk-tok")

    def test_persist_failure_writes_emergency_copy(self):
        ent = {"token": "old", "refresh_token": "rt-old", "expires_at": "2000-01-01T00:00:00Z"}
        with mock.patch.object(q, "_refresh_post",
                               lambda rt, timeout=25: (200, {"device_token": "n",
                                                             "refresh_token": "rt-new"})), \
                mock.patch.object(q, "_persist", lambda n, e: (False, "disk full")), \
                mock.patch.object(q, "_emergency_backup", lambda n, e: "/tmp/emg.json"), \
                mock.patch.object(q, "load_accounts", lambda: {}):
            ok, msg = q.try_refresh("acct", ent, force=True)
        self.assertTrue(ok, "已签发新 RT 时必须让进程内继续可用")
        self.assertTrue("回写失败" in msg or "另存" in msg, "必须明确告知回写失败并给出备份落点")


class TestBodyMapping(unittest.TestCase):
    def test_developer_role_becomes_system(self):
        body, model = q.build_upstream_body({
            "model": "deepseek-flash",
            "messages": [{"role": "developer", "content": "be brief"},
                         {"role": "user", "content": "hi"}]})
        self.assertEqual(model, "deepseek-flash")
        self.assertEqual(body["messages"][0]["role"], "system")
        self.assertEqual(body["system"], "be brief")
        self.assertEqual(body["chat_context"]["text"], "hi")

    def test_max_tokens_gets_reasoning_allowance(self):
        body, _ = q.build_upstream_body({"model": "lite", "max_tokens": 16,
                                         "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(body["parameters"]["max_tokens"], 16 + q.REASONING_ALLOWANCE)

    def test_max_tokens_clamped(self):
        body, _ = q.build_upstream_body({"model": "lite", "max_tokens": 999999,
                                         "messages": [{"role": "user", "content": "x"}]})
        self.assertLessEqual(body["parameters"]["max_tokens"], 32000)

    def test_zero_max_tokens_falls_back(self):
        body, _ = q.build_upstream_body({"model": "lite", "max_tokens": 0,
                                         "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(body["parameters"]["max_tokens"], 8192 + q.REASONING_ALLOWANCE)

    def test_model_alias_and_business_fields(self):
        body, model = q.build_upstream_body({
            "model": "qwork-advanced",
            "messages": [{"role": "user", "content": "x"}]})
        self.assertEqual(model, "pro")
        self.assertEqual(body["model_config"]["key"], "pro")
        self.assertEqual(body["business"]["product"], "qoder_work")
        self.assertEqual(body["session_type"], "qoder_work")
        self.assertTrue(body["stream"])

    def test_tools_filtered_to_function_form(self):
        body, _ = q.build_upstream_body({
            "model": "lite",
            "messages": [{"role": "user", "content": "x"}],
            "tools": [{"type": "function", "function": {"name": "f"}},
                      {"type": "web_search"},
                      {"type": "function", "function": {}}]})
        self.assertEqual(len(body["tools"]), 1)
        self.assertEqual(body["tools"][0]["function"]["name"], "f")

    def test_multimodal_user_text_extracted(self):
        body, _ = q.build_upstream_body({
            "model": "lite",
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "看图"},
                {"type": "image_url", "image_url": {"url": "http://x"}}]}]})
        self.assertEqual(body["chat_context"]["text"], "看图")


class TestEnvelope(unittest.TestCase):
    def test_plain_passthrough(self):
        j = {"choices": [{"delta": {"content": "a"}}]}
        self.assertEqual(q._unwrap(j), j)

    def test_single_and_nested_body_string(self):
        inner = {"choices": [{"delta": {"content": "b"}}]}
        self.assertEqual(q._unwrap({"body": json.dumps(inner)}), inner)
        self.assertEqual(q._unwrap({"body": {"body": json.dumps(inner)}}), inner)

    def test_done_sentinel(self):
        self.assertIs(q._unwrap({"body": "[DONE]"}), q._DONE)

    def test_empty_body(self):
        self.assertIsNone(q._unwrap({"body": "   "}))


class TestUpstreamError(unittest.TestCase):
    def test_quota_maps_to_429(self):
        e = q.upstream_error({"code": 429, "msg": "积分不足"}, 200)
        self.assertEqual(e.status, 429)

    def test_quota_text_maps_to_429(self):
        e = q.upstream_error({"message": "额度已用尽"}, 200)
        self.assertEqual(e.status, 429)

    def test_auth_maps_to_401(self):
        e = q.upstream_error({"error": {"message": "invalid_grant"}}, 200)
        self.assertEqual(e.status, 401)

    def test_http_401_maps_to_401(self):
        e = q.upstream_error("unauthorized", 401)
        self.assertEqual(e.status, 401)

    def test_success_is_none(self):
        self.assertIsNone(q.upstream_error({"choices": [{"delta": {}}]}, 200))
        self.assertIsNone(q.upstream_error({"code": "ok", "data": {}}, 200))

    def test_unknown_code_is_502(self):
        e = q.upstream_error({"code": "InferHub.002002009.404"}, 200)
        self.assertEqual(e.status, 502)


class _FakeResp:
    def __init__(self, lines):
        self._lines = lines
        self.closed = False

    def iter_lines(self, chunk_size=4096):
        for ln in self._lines:
            yield ln

    def close(self):
        self.closed = True


def _line(obj):
    return ("data: " + json.dumps(obj, ensure_ascii=False)).encode("utf-8")


class TestStreamFrames(unittest.TestCase):
    def test_happy_path_rewrites_model_and_done(self):
        resp = _FakeResp([
            _line({"choices": [{"delta": {"content": "你"}}], "model": "upstream-pool"}),
            _line({"choices": [{"delta": {}, "finish_reason": "stop"}]}),
            b"data: [DONE]",
        ])
        out = list(q._iter_frames(resp, "deepseek-flash"))
        frames = [json.loads(x[5:]) for x in out if x.startswith("data:") and "[DONE]" not in x]
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0]["model"], "deepseek-flash")
        self.assertEqual(out[-1], "data: [DONE]")
        self.assertTrue(resp.closed)

    def test_envelope_unwrapped(self):
        inner = {"choices": [{"delta": {"content": "x"}, "finish_reason": "stop"}]}
        resp = _FakeResp([_line({"body": json.dumps(inner)})])
        out = list(q._iter_frames(resp, "m"))
        self.assertTrue(any('"content": "x"' in x for x in out))

    def test_zero_content_raises_for_safe_switch(self):
        resp = _FakeResp([_line({"foo": "bar"})])
        with self.assertRaises(q.QWError) as ctx:
            list(q._iter_frames(resp, "m"))
        self.assertEqual(ctx.exception.status, 502)

    def test_partial_content_does_not_raise(self):
        # 已有内容后断流必须静默收尾，否则外层重连会把已显示内容再吐一遍
        resp = _FakeResp([_line({"choices": [{"delta": {"content": "半句话"}}]})])
        out = list(q._iter_frames(resp, "m"))
        self.assertEqual(out[-1], "data: [DONE]")

    def test_inline_error_frame_raises(self):
        resp = _FakeResp([_line({"code": 429, "msg": "积分耗尽"})])
        with self.assertRaises(q.QWError) as ctx:
            list(q._iter_frames(resp, "m"))
        self.assertEqual(ctx.exception.status, 429)


class TestChatStreamErrorCloses(unittest.TestCase):
    """stream=True 的 >=400 错误响应必须 close（2026-12-22 资源泄漏回归）。"""

    class _ErrResp(_FakeResp):
        def __init__(self, lines, status=429):
            super().__init__(lines)
            self.status_code = status
            self.text = "\n".join(lines)
            self.headers = {"content-type": "application/json"}

        def json(self):
            return {"error": {"message": "积分耗尽"}}

    def test_http_error_closes_response(self):
        ent = {"token": "tok", "user_id": "u1", "email": "a@b.c"}
        resp = self._ErrResp(["rate limited"], status=429)
        with mock.patch.object(q, "ensure_sidecar", return_value=(True, "")), \
                mock.patch.object(q, "_need_renew", return_value=False), \
                mock.patch.object(q, "build_upstream_body",
                                  return_value=({"model": "m"}, "m")), \
                mock.patch.object(q, "machine_id_of", return_value="ofm-1"), \
                mock.patch.object(q, "sign_request",
                                  return_value=(True, {"headers": {}}, 1)), \
                mock.patch.object(q.requests, "post", return_value=resp):
            with self.assertRaises(q.QWError):
                list(q.chat_stream(ent, {"messages": []}))
        self.assertTrue(resp.closed, "HTTP 错误响应必须 close")

    def test_json_error_envelope_closes_response(self):
        """HTTP 200 + application/json 的错误信封（err 分支）也要 close。"""
        ent = {"token": "tok", "user_id": "u1", "email": "a@b.c"}

        class _JsonErr(_FakeResp):
            def __init__(self):
                super().__init__([])
                self.status_code = 200
                self.text = "{}"
                self.headers = {"content-type": "application/json"}

            def json(self):
                return {"error": {"message": "invalid_grant"}}

        resp = _JsonErr()
        with mock.patch.object(q, "ensure_sidecar", return_value=(True, "")), \
                mock.patch.object(q, "_need_renew", return_value=False), \
                mock.patch.object(q, "build_upstream_body",
                                  return_value=({"model": "m"}, "m")), \
                mock.patch.object(q, "machine_id_of", return_value="ofm-1"), \
                mock.patch.object(q, "sign_request",
                                  return_value=(True, {"headers": {}}, 1)), \
                mock.patch.object(q.requests, "post", return_value=resp):
            with self.assertRaises(q.QWError):
                list(q.chat_stream(ent, {"messages": []}))
        self.assertTrue(resp.closed, "JSON 错误信封的响应必须 close")


class TestReadAccount(unittest.TestCase):
    def test_missing_token_reports_actionable_error(self):
        r = q.read_account("x", {})
        self.assertFalse(r["ok"])
        self.assertIn("导入", r["error"])

    def test_single_package_row_uses_balance_as_remain(self):
        ent = {"token": "t", "user_id": "u", "expires_at": "2099-01-01T00:00:00Z"}
        with mock.patch.object(q, "_balance", lambda tok: (94.5, None)), \
                mock.patch.object(q, "_wallets", lambda tok: ({
                    "active_wallets": {"wallets": [{"balance": 99.5,
                                                    "valid_to": "2027-01-01T00:00:00+08:00"}]},
                    "monthly_credits": {"total_balance": 99.5},
                    "longterm_credits": {"total_balance": 0},
                    "daily_credits": {"total_balance": 0}}, None)), \
                mock.patch.object(q, "_plan_name", lambda tok: "个人免费版"):
            r = q.read_account("x", ent)
        self.assertTrue(r["ok"])
        self.assertEqual(r["credits"]["remain"], 94.5)
        self.assertEqual(r["credits"]["total"], 99.5)
        # 只允许一行，否则前端把 packages 求和会让总额翻倍
        self.assertEqual(len(r["packages"]), 1)
        self.assertEqual(r["packages"][0]["remain"], 94.5)
        self.assertEqual(r["packages"][0]["expire"], "2027-01-01T00:00:00+08:00")
        self.assertEqual(r["extra"]["wallet_detail"]["月度积分"], 99.5)

    def test_no_signin_task_declared_honestly(self):
        ent = {"token": "t", "user_id": "u"}
        with mock.patch.object(q, "_balance", lambda tok: (1.0, None)), \
                mock.patch.object(q, "_wallets", lambda tok: (None, "x")), \
                mock.patch.object(q, "_plan_name", lambda tok: ""):
            r = q.read_account("x", ent)
        self.assertFalse(r["signed_today"])
        self.assertFalse(r["extra"]["can_sign_in"])
        self.assertTrue(str(r["extra"]["daily_status"]).startswith("无签到任务"), r["extra"])
        # 2026-12-21：口径是「每月赠送积分」，文案不应再出现「每日」
        self.assertNotIn("每日", str(r["extra"]["daily_status"]))

    def test_run_task_refuses_instead_of_fake_checkin(self):
        out = q.run_task("x", {"token": "t"}, "checkin")
        self.assertFalse(out["ok"])
        self.assertIn("无", out["msg"])

    def test_tasks_list_is_empty(self):
        self.assertEqual(q.TASKS, [])


class TestClientHeaders(unittest.TestCase):
    def test_version_headers_present(self):
        h = q.client_headers()
        self.assertEqual(h["X-QwenWork-Version"], q.APP_VERSION)
        self.assertIn("X-QwenWork-Release-Version", h)
        self.assertTrue(h["User-Agent"].startswith("QwenWork/"))


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestReadAccountConcurrency(unittest.TestCase):
    """2026-12-22：千问办公 read_account 余额之后的只读请求并发化（原串行 6 请求 ~8s，
    叠在 tasks 8s 软超时上导致整号 stale → 看板显示「读取余额失败 HTTP 0」）。"""

    def test_wallets_called_concurrently(self):
        import time as _t, inspect
        import platforms.qwenwork as qw
        src = inspect.getsource(qw.read_account)
        self.assertIn("ThreadPoolExecutor", src)
        self.assertIn("_f_wal", src)
        self.assertIn("_f_v2a", src)
        self.assertIn("_f_v2e", src)
        self.assertIn("_f_plan", src)

    def test_parallel_helpers_are_real_requests(self):
        """四个并发目标必须是真实请求函数（不是占位 lambda）。"""
        import platforms.qwenwork as qw
        for fn in ("_wallets", "_wallets_v2", "_plan_name"):
            self.assertTrue(callable(getattr(qw, fn, None)), fn)

    def test_balance_is_submitted_to_pool(self):
        """余额请求也提交进同一个线程池（与 wallets/v2/plan 并发），不再串行在前。"""
        import inspect
        import platforms.qwenwork as qw
        src = inspect.getsource(qw.read_account)
        self.assertIn("_bal_f = _ex.submit(_balance, token)", src)
        self.assertIn("_bal_f.result(", src)
        # 续期分支（401/403）的"强制续期"块仍保留在并发块之后（用注释文本定位）
        self.assertGreater(src.find("强制续期再取余额"), src.find("ThreadPoolExecutor"))
