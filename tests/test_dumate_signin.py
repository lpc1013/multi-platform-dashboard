# -*- coding: utf-8 -*-
"""DuMate 签到语义回归（2026-12-04 修正）

背景：一键执行时 4 个号全报「DuMate 禁止访问该账号（HTTP 403 · code 10001）…风控/封禁」，
实测后确认是**两处误判**：

  1. 域名错：www.dumate.cn 的 POST 与 growth-plan 命名空间被 BFE 网关直接 403
     （响应头 Server: bfe、无 X-Bce-Request-Id），请求根本没到应用层；
     换 console.bce.baidu.com 并带 csrftoken 头后全部 200。
  2. 流程错：旧实现不看状态直接 POST，服务端对「今日已领」回 403 {"error":"forbidden"}，
     于是每天第二次执行必报一次假封号。实测 4 个号当时都已签到（连签 4 天）。

本测试锁定以下不变量：
  1. hasIssued=true 时不得再发 POST（幂等），直接返回成功
  2. 只有未签时才 POST；POST 成功后再复查状态并尝试 PC 端额外奖励
  3. POST 失败但复查显示已领 → 按成功处理（网关抖动/幂等场景）
  4. 网关 403 的文案不得出现「账号级限制 / 封禁 / 重新登录」等误导表述
  5. csrftoken 取自 bce-user-info Cookie（URL 解码 + 去引号），且请求走 console 域名
"""
import sys
import os
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import platforms.baidu_dumate as dm  # noqa: E402


COOKIE = "BDUSS=abc; STOKEN=def; bce-user-info=%222026-10-26T08%3A52%3A37Z%7C92db85%22"


def _ok_info(issued=True, times=4, points=2000):
    return {"ok": True, "status": 200, "expired": False, "forbidden": False, "gateway": False,
            "data": {"code": 0, "success": True,
                     "result": {"hasIssued": issued, "totalTimes": times, "totalPoints": points,
                                "signInDays": ["2026-12-04"]}}}


def _gateway_403():
    return {"ok": False, "status": 403, "expired": False, "forbidden": True, "gateway": True,
            "data": {"error": "forbidden"}}


class TestCsrf(unittest.TestCase):
    def test_csrf_from_bce_user_info(self):
        """URL 编码的值要解码，引号要去掉。"""
        self.assertEqual(dm._csrf_of(COOKIE), "2026-10-26T08:52:37Z|92db85")

    def test_csrf_missing(self):
        self.assertEqual(dm._csrf_of("BDUSS=abc"), "")


class TestRequestLayer(unittest.TestCase):
    def test_uses_console_base_and_csrf_header(self):
        captured = {}

        class R:
            status_code = 200
            headers = {"Server": "nginx", "X-Bce-Request-Id": "rid"}

            @staticmethod
            def json():
                return {"code": 0, "success": True, "result": {}}

            text = ""

        def fake_request(method, url, headers=None, data=None, timeout=None, verify=None):
            captured.update(url=url, headers=headers or {}, method=method)
            return R()

        with mock.patch.object(dm.requests, "request", side_effect=fake_request):
            dm._request(COOKIE, "POST", "/api/dumate/points/loginBonus", {})

        self.assertTrue(captured["url"].startswith(dm.CONSOLE), captured["url"])
        self.assertEqual(captured["headers"].get("csrftoken"), "2026-10-26T08:52:37Z|92db85")

    def test_gateway_flag_when_bfe_without_request_id(self):
        class R:
            status_code = 403
            headers = {"Server": "bfe"}
            text = '{"error":"forbidden"}'

            @staticmethod
            def json():
                return {"error": "forbidden"}

        with mock.patch.object(dm.requests, "request", return_value=R()):
            res = dm._request(COOKIE, "POST", "/api/dumate/points/loginBonus", {})
        self.assertTrue(res["gateway"])
        self.assertFalse(res["expired"])


class TestCheckinIdempotent(unittest.TestCase):
    def test_already_signed_does_not_post(self):
        """已签到 → 只读状态，不发 POST。"""
        with mock.patch.object(dm, "_login_bonus_info", return_value=(
                {"has_issued": True, "total_times": 4, "total_points": 2000,
                 "sign_in_days": []}, None)), \
             mock.patch.object(dm, "_request") as req:
            ok, msg = dm._claim_login_bonus(COOKIE)
        self.assertTrue(ok)
        self.assertIn("今日已签到", msg)
        self.assertIn("连签 4 天", msg)
        req.assert_not_called()

    def test_fresh_claim_posts_then_rechecks(self):
        infos = [({"has_issued": False, "total_times": 3, "total_points": 1800, "sign_in_days": []}, None),
                 ({"has_issued": True, "total_times": 4, "total_points": 2000, "sign_in_days": []}, None)]
        post_ok = {"ok": True, "status": 200, "expired": False, "forbidden": False,
                   "gateway": False, "data": {"code": 0, "success": True, "result": True}}
        with mock.patch.object(dm, "_login_bonus_info", side_effect=infos), \
             mock.patch.object(dm, "_request", return_value=post_ok) as req, \
             mock.patch.object(dm, "_pc_bonus_grant", return_value=(None, "PC 端无待领活动")):
            ok, msg = dm._claim_login_bonus(COOKIE)
        self.assertTrue(ok)
        self.assertIn("签到成功", msg)
        self.assertIn("连签 4 天", msg)
        req.assert_called_once()

    def test_post_403_but_state_says_issued_is_success(self):
        infos = [({"has_issued": False, "total_times": 3, "total_points": 1800, "sign_in_days": []}, None),
                 ({"has_issued": True, "total_times": 4, "total_points": 2000, "sign_in_days": []}, None)]
        with mock.patch.object(dm, "_login_bonus_info", side_effect=infos), \
             mock.patch.object(dm, "_request", return_value=_gateway_403()):
            ok, msg = dm._claim_login_bonus(COOKIE)
        self.assertTrue(ok)
        self.assertIn("已签到", msg)

    def test_post_403_still_unissued_reports_gateway_not_ban(self):
        info = {"has_issued": False, "total_times": 3, "total_points": 1800, "sign_in_days": []}
        with mock.patch.object(dm, "_login_bonus_info", return_value=(info, None)), \
             mock.patch.object(dm, "_request", return_value=_gateway_403()):
            ok, msg = dm._claim_login_bonus(COOKIE)
        self.assertFalse(ok)
        self.assertIn("网关", msg)
        for bad in ("封禁", "账号级限制", "重新登录"):
            self.assertNotIn(bad, msg)


class TestPcBonusGrant(unittest.TestCase):
    def test_grants_available_activity(self):
        status = {"ok": True, "status": 200, "expired": False, "forbidden": False, "gateway": False,
                  "data": {"code": 0, "success": True,
                           "result": [{"activityId": "new_r8m3x9", "activityStatus": "available",
                                       "granted": False}]}}
        grant = {"ok": True, "status": 200, "expired": False, "forbidden": False, "gateway": False,
                 "data": {"code": 0, "success": True, "result": True}}
        with mock.patch.object(dm, "_request", side_effect=[status, grant]) as req, \
             mock.patch.object(dm.time, "sleep"):
            got, msg = dm._pc_bonus_grant(COOKIE)
        self.assertEqual(got, 1)
        self.assertIn("PC 端已领取", msg)
        self.assertEqual(req.call_count, 2)

    def test_retired_activity_is_not_an_error(self):
        gone = {"ok": False, "status": 200, "expired": False, "forbidden": False, "gateway": False,
                "data": {"code": 410101, "message": "活动不存在", "success": False}}
        with mock.patch.object(dm, "_request", return_value=gone):
            got, msg = dm._pc_bonus_grant(COOKIE)
        self.assertIsNone(got)
        self.assertIn("活动不存在", msg)


if __name__ == "__main__":
    unittest.main()
