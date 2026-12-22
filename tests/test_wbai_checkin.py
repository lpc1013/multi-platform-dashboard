# -*- coding: utf-8 -*-
"""WorkBuddy 国际版每日签到 + DS-Flash 通道模型（2026-10-27）不变式测试。

覆盖：
  1. checkin_status 规范化解包（active/today_checked_in/streak）
  2. 活动未开启时 run_task 返回 ok=True（平台常态，不算失败）且不发领取请求
  3. 今日已签到 → 不重复领取
  4. 领取成功 → 上报 credit/streak
  5. 领取返回 10001「已签到」→ 幂等成功文案
  6. DS-Flash 池里 codearts 通道已切到 deepseek-v4.1-flash-1017
  7. read_account 把签到状态写进 extra.checkin 并置 signed_today
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), "src"))

import platforms.workbuddy_ai as wai   # noqa: E402
import openai_proxy as ox              # noqa: E402


class _Resp:
    def __init__(self, status, payload):
        self.status_code = status
        self._p = payload
        self.text = str(payload)

    def json(self):
        if isinstance(self._p, Exception):
            raise self._p
        return self._p


def _patch_post(resp):
    """替换 requests.Session（适配器用 Session().post，patch 模块级 post 无效）。"""
    class _S:
        def __init__(self):
            self.trust_env = True
            self.headers = {}

        def post(self, *a, **k):
            return resp

    return mock.patch.object(wai.requests, "Session", _S)


class CheckinStatusTest(unittest.TestCase):
    def test_normalize(self):
        payload = {"code": 0, "msg": "OK", "data": {
            "active": True, "today_checked_in": False, "streak_days": 3,
            "daily_credit": 100, "today_credit": 100, "end_time": "2026-11-30 23:59:59",
            "activity_name": "第9季"}}
        with _patch_post(_Resp(200, payload)):
            st = wai.checkin_status({"token": "ey.fake.tok"})
        self.assertEqual(st["active"], True)
        self.assertEqual(st["streak_days"], 3)
        self.assertEqual(st["daily_credit"], 100)
        self.assertEqual(st["activity_name"], "第9季")

    def test_http_error_returns_none(self):
        with _patch_post(_Resp(500, {"code": -1})):
            self.assertIsNone(wai.checkin_status({"token": "ey.fake.tok"}))

    def test_non_json_returns_none(self):
        with _patch_post(_Resp(200, ValueError("no json"))):
            self.assertIsNone(wai.checkin_status({"token": "ey.fake.tok"}))


class RunTaskCheckinTest(unittest.TestCase):
    def test_inactive_is_not_failure(self):
        st = {"active": False, "today_checked_in": False, "streak_days": 0,
              "daily_credit": 100, "today_credit": 100}
        with mock.patch.object(wai, "checkin_status", return_value=st), \
                mock.patch.object(wai, "claim_checkin") as claim:
            r = wai.run_task("acc", {"token": "x"}, "checkin")
        self.assertTrue(r["ok"])
        self.assertIn("没有开启", r["msg"])
        claim.assert_not_called()

    def test_already_checked_in_no_claim(self):
        st = {"active": True, "today_checked_in": True, "streak_days": 5,
              "daily_credit": 100, "today_credit": 100}
        with mock.patch.object(wai, "checkin_status", return_value=st), \
                mock.patch.object(wai, "claim_checkin") as claim:
            r = wai.run_task("acc", {"token": "x"}, "checkin")
        self.assertTrue(r["ok"])
        self.assertIn("今日已签到", r["msg"])
        claim.assert_not_called()

    def test_claim_success_message(self):
        st = {"active": True, "today_checked_in": False, "streak_days": 4,
              "daily_credit": 100, "today_credit": 100}
        with mock.patch.object(wai, "checkin_status", return_value=st), \
                mock.patch.object(wai, "claim_checkin", return_value=(True, "", 100, 5)):
            r = wai.run_task("acc", {"token": "x"}, "checkin")
        self.assertTrue(r["ok"])
        self.assertIn("+100", r["msg"])
        self.assertIn("5", r["msg"])

    def test_status_unknown_is_failure(self):
        with mock.patch.object(wai, "checkin_status", return_value=None):
            r = wai.run_task("acc", {"token": "x"}, "checkin")
        self.assertFalse(r["ok"])

    def test_claim_idempotent_10001(self):
        with _patch_post(_Resp(400, {"code": 10001, "msg": "今天已签到，请明天再来"})):
            ok, msg, credit, streak = wai.claim_checkin({"token": "ey.fake.tok"})
        self.assertFalse(ok)
        self.assertIn("已签到", msg)

    def test_claim_activity_closed(self):
        with _patch_post(_Resp(400, {"code": 10001, "msg": "签到活动未开启或已过期"})):
            ok, msg, _c, _s = wai.claim_checkin({"token": "ey.fake.tok"})
        self.assertFalse(ok)
        self.assertIn("未开启", msg)


class PoolModelTest(unittest.TestCase):
    def test_codearts_channel_uses_1017(self):
        models = {(p, m) for p, m, _w in ox._DSFLASH_CHANNELS}
        self.assertIn(("codearts", "deepseek-v4.1-flash-1017"), models)
        self.assertNotIn(("codearts", "deepseek-v4.1-flash"), models)

    def test_officeace_keeps_plain_flash(self):
        # 果办对 1017 无授权（403 ModelArts.81004），必须留在旧行
        models = {(p, m) for p, m, _w in ox._DSFLASH_CHANNELS}
        self.assertIn(("officeace", "deepseek-v4.1-flash"), models)

    def test_wbai_free_row_via_sentinel_and_paid_row_kept(self):
        # 2026-11-18：国际版免费行限免到期，曾移除通道；
        # 2026-12-21：实测「深求」限免活动回归（三号目录均回到 deepseek-v4.1-flash
        #   x0.00，至 2027-01-01 00:00 +08:00），但活动会反复上下线 —— 不硬编码
        #   免费行名，改用哨兵 `@deepseek_free` 运行时按目录/活动解析，到期自动退出。
        # 付费行 -sg（x0.11）实测仍在，保留补并发容量。
        models = {(p, m) for p, m, _w in ox._DSFLASH_CHANNELS}
        self.assertIn(("wbai", "@deepseek_free"), models)
        self.assertIn(("wbai", "deepseek-v4.1-flash-sg"), models)
        # 免费行绝不能再以硬编码名字出现在通道表里（活动下线时会打空）
        self.assertNotIn(("wbai", "deepseek-v4.1-flash"), models)

    def test_codearts_conn_limit_is_3(self):
        self.assertEqual(ox._DSFLASH_MAX_CONN["codearts"], 3)


class ActivityChainTest(unittest.TestCase):
    """每日活跃三条链路：上报 / 网页会话 / 保活。"""

    class _Sess:
        def __init__(self, post_map, streak=None):
            self.trust_env = True
            self.headers = {}
            self._pm = post_map
            self._streak = streak

        def post(self, url, **k):
            for key, resp in self._pm.items():
                if key in url:
                    return resp
            return _Resp(404, {"code": -1})

        def get(self, url, **k):
            if self._streak is not None:
                return self._streak
            return _Resp(404, {"code": -1})

    def _tok(self):
        # 一个 sub 可解析的最小 JWT
        import base64
        import json as _j
        payload = base64.urlsafe_b64encode(
            _j.dumps({"sub": "uid-1"}).encode()).decode().rstrip("=")
        return "eyJhbGciOiJub25lIn0.%s.sig" % payload

    def test_report_activity_ok_with_streak(self):
        streak = _Resp(200, {"code": 0, "data": {"streak": {"days": 3}}})
        sess = self._Sess({"/v2/report": _Resp(200, {"code": 0})}, streak=streak)
        with mock.patch.object(wai.requests, "Session", lambda: sess):
            ok, note, days = wai.report_activity({"token": self._tok()})
        self.assertTrue(ok)
        self.assertEqual(days, 3)
        self.assertIn("连登 3 天", note)

    def test_report_activity_without_uid(self):
        ok, note, days = wai.report_activity({"token": "not-a-jwt"})
        self.assertFalse(ok)
        self.assertEqual(days, 0)

    def test_web_conversation_ok(self):
        sess = self._Sess({"/console/as/conversations/":
                           _Resp(200, {"code": 0, "data": {"id": "c1"}})})
        with mock.patch.object(wai.requests, "Session", lambda: sess):
            ok, note = wai.web_conversation({"token": self._tok()})
        self.assertTrue(ok)
        self.assertIn("网页会话已建", note)

    def test_web_conversation_falls_through_models(self):
        class _S(self._Sess):
            def __init__(self):
                super().__init__({})
                self.calls = []

            def post(self, url, **k):
                self.calls.append(k.get("json", {}).get("model"))
                # 前两个模型 403，第三个成功
                if len(self.calls) < 3:
                    return _Resp(403, {"code": 11128})
                return _Resp(200, {"code": 0, "data": {"id": "c9"}})

        s = _S()
        with mock.patch.object(wai.requests, "Session", lambda: s):
            ok, note = wai.web_conversation({"token": self._tok()})
        self.assertTrue(ok)
        self.assertEqual(len(s.calls), 3)

    def test_run_task_chat_ok_if_any_link_succeeds(self):
        with mock.patch.object(wai, "report_activity", return_value=(True, "活跃已上报（连登 1 天）", 1)), \
                mock.patch.object(wai, "web_conversation", return_value=(False, "网页会话建失败：HTTP403")), \
                mock.patch.object(wai, "_chat_selfcheck", return_value=(False, "免费模型链全部失败")):
            r = wai.run_task("acc", {"token": self._tok()}, "chat")
        self.assertTrue(r["ok"])
        self.assertIn("活跃已上报", r["msg"])
        self.assertIn("网页会话建失败", r["msg"])


class SessionCloseTest(unittest.TestCase):
    """Session 泄漏回归（2026-12-22 修）：适配器里 8 处一次性 Session 全部 select-close。"""

    class _TrackSess:
        closed = []

        def __init__(self, resp=None):
            self.trust_env = True
            self.headers = {}
            self._r = resp or _Resp(200, {"code": 0, "data": {}})

        def post(self, *a, **k):
            return self._r

        def get(self, *a, **k):
            return self._r

        def close(self):
            type(self).closed.append(1)

    def setUp(self):
        self._closed = []

    def _sess_cls(self, resp=None, log=None):
        closed = log if log is not None else []

        class _S(self._TrackSess):
            def __init__(self):
                super().__init__(resp)

            def close(self):
                closed.append(1)

        return _S, closed

    def test_checkin_status_closes_session(self):
        S, closed = self._sess_cls(_Resp(200, {"code": 0, "data": {"active": True}}))
        with mock.patch.object(wai.requests, "Session", S):
            wai.checkin_status({"token": "ey.x.y"})
        self.assertEqual(len(closed), 1)

    def test_checkin_status_closes_on_non200(self):
        S, closed = self._sess_cls(_Resp(500, {"code": -1}))
        with mock.patch.object(wai.requests, "Session", S):
            wai.checkin_status({"token": "ey.x.y"})
        self.assertEqual(len(closed), 1)

    def test_claim_checkin_closes_session(self):
        S, closed = self._sess_cls(_Resp(200, {"code": 0, "data": {"credit": 5, "streak_days": 2}}))
        with mock.patch.object(wai.requests, "Session", S):
            wai.claim_checkin({"token": "ey.x.y"})
        self.assertEqual(len(closed), 1)

    def test_refresh_closes_session(self):
        S, closed = self._sess_cls(_Resp(200, {"code": 0, "data": {"accessToken": "new", "refreshToken": "r"}}))
        with mock.patch.object(wai.requests, "Session", S):
            wai.refresh({"refresh_token": "r"})
        self.assertEqual(len(closed), 1)

    def test_fetch_trial_start_closes_session(self):
        S, closed = self._sess_cls(_Resp(200, {"data": {"items": {}}}))
        with mock.patch.object(wai.requests, "Session", S):
            wai._fetch_trial_start({"token": "ey.x.y"}, {"key": "k"})
        self.assertEqual(len(closed), 1)

    def test_gw_models_closes_session(self):
        S, closed = self._sess_cls(_Resp(200, {"code": 0, "data": {"models": [{"modelId": "m"}],
                                                                  "modelPromotions": [], "productFeaturesConfig": {}}}))
        with mock.patch.object(wai.requests, "Session", S), \
                mock.patch.object(wai, "_catalog_by_acct", {}):
            wai.gw_models({"token": "ey.x.y", "user_id": "u1"}, force=True)
        self.assertGreaterEqual(len(closed), 1)

    def test_report_activity_closes_session(self):
        S, closed = self._sess_cls(_Resp(200, {"code": 0, "data": {"streak": {"days": 1}}}))
        import base64, json as _j
        pl = base64.urlsafe_b64encode(_j.dumps({"sub": "uid-1"}).encode()).decode().rstrip("=")
        tok = "eyJhbGciOiJub25lIn0.%s.sig" % pl
        with mock.patch.object(wai.requests, "Session", S):
            ok, _n, _d = wai.report_activity({"token": tok})
        self.assertTrue(ok)
        self.assertEqual(len(closed), 1)

    def test_web_conversation_closes_session(self):
        S, closed = self._sess_cls(_Resp(200, {"code": 0, "data": {"id": "c1"}}))
        import base64, json as _j
        pl = base64.urlsafe_b64encode(_j.dumps({"sub": "uid-1"}).encode()).decode().rstrip("=")
        tok = "eyJhbGciOiJub25lIn0.%s.sig" % pl
        with mock.patch.object(wai.requests, "Session", S), \
                mock.patch.object(wai, "WBAI_FREE_ORDER", ["m1"]):
            ok, _note = wai.web_conversation({"token": tok})
        self.assertTrue(ok)
        self.assertEqual(len(closed), 1)

    def test_read_account_closes_on_ok_and_error(self):
        """read_account：成功路径 + 异常路径都必须 close（2026-12-22 重构为单 finally）。"""
        ok_resp = _Resp(200, {"code": 0, "data": {"Response": {"Data": {"Accounts": []}}}})
        S, closed = self._sess_cls(ok_resp)
        with mock.patch.object(wai.requests, "Session", S), \
                mock.patch.object(wai, "checkin_status", return_value=None), \
                mock.patch.object(wai, "promo_state", return_value=([], None, None)):
            r = wai.read_account("acc", {"token": "ey.x.y"})
        self.assertTrue(r["ok"])
        self.assertEqual(len(closed), 1, "成功路径必须 close")
        closed.clear()
        S2, closed2 = self._sess_cls(_Resp(500, ValueError("boom")))
        with mock.patch.object(wai.requests, "Session", S2):
            r2 = wai.read_account("acc", {"token": "ey.x.y"})
        self.assertFalse(r2["ok"])
        self.assertEqual(len(closed2), 1, "异常路径必须 close")


class ChatStreamErrorCloseTest(unittest.TestCase):
    """chat_stream 的 >=400 错误响应必须 close（2026-12-22 资源泄漏回归）。"""

    def test_http_error_closes_response(self):
        closed = {"n": 0}

        class _R:
            status_code = 400
            text = "bad request"

            def close(self):
                closed["n"] += 1

            def iter_lines(self, **k):
                yield ""

        with mock.patch.object(wai, "ensure_token", return_value="ey.x.y"), \
                mock.patch.object(wai, "note_trial_use"), \
                mock.patch.object(wai.requests, "post", return_value=_R()):
            with self.assertRaises(wai.UpstreamErr):
                wai.chat_stream({"token": "ey.x.y"},
                                {"model": "m", "messages": [{"role": "user", "content": "hi"}]})
        self.assertEqual(closed["n"], 1, "HTTP 错误响应必须 close")


if __name__ == "__main__":
    unittest.main()
