# -*- coding: utf-8 -*-
"""ZCode「鸡蛋」接口迁移回归测试（2026-11-14）

背景：2026-11-03 起上游把赠送套餐从 `billing/current` / `billing/preview`
迁到 `marketing/touch` 的 banner，并按 `X-ZCode-App-Version` 灰度（≥3.17.1）。
旧 zcode.py 用 3.14.3 版本头 + 旧 preview + 顶层 deliveries 解析，于是「检测不到」；
`credits` 写死 0，于是「显示不及时」；空 feed 又被判成「今日已签」。

本测试锁定：
  1. 只打 balance + touch，不再轮询废弃的 current / preview
  2. 版本头/UA 为 3.17.2；seq 进程内自增且不是分页
  3. 新 banner schema（resource_position / claim_zcode_plan / zcode_plan）能解析
  4. billing/balance 的 plans + balances 映射为 credits / quota_text
  5. 五态：已领生效 / 已领待生效 / 有可领 / 未到窗口 / 暂无投放 / 上期已过期
  6. 空 feed 不再误报「已签」；窗口按上游时间戳（CST）判断
  7. run_task 不伪造 claim / confirm 上报，只提示到客户端点
"""
import os
import sys
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import platforms.zcode as z  # noqa: E402

# 社区抓包里的真实窗口：2026-11-03 19:00 CST → 11-04 09:00 CST
START = 1793703600
END = 1793754000
ACTIVE_NOW = START + 3600
UPCOMING_NOW = START - 3600
EXPIRED_NOW = END + 60


def _banner(now, starts=START, ends=END, plan_id="zcode-v3-start-plan-1103"):
    """v3.17.2 的 resource_position:"banner" 投放（字段按社区抓包还原）。"""
    plan = {
        "plan_id": plan_id, "name": "ZCODE GLOBAL BUILD", "priority": 10,
        "starts_at": starts, "ends_at": ends,
        "entitlements": [{"show_name": "GLM-5.3-Flash", "grant_units": 300000000,
                          "capabilities": ["model:glm-5.3-flash"]}],
    }
    return {"code": 0, "msg": "", "data": {
        "server_time": now, "language": "zh-CN",
        "deliveries": [{
            "campaign_id": "2101141259813175296",
            "resource_position": "banner",
            "banner": {
                "buttons": [
                    {"action": {"type": "close"}},
                    {"action": {"type": "claim_zcode_plan", "args": {"plan_id": plan_id}}},
                ],
                "background": {"type": "image", "args": {"zcode_plan": plan}},
            },
        }],
    }}


def _touch_empty(now=ACTIVE_NOW):
    return {"code": 0, "data": {"server_time": now, "language": "zh-CN", "deliveries": []}}


def _bal_empty(now=ACTIVE_NOW):
    return {"code": 0, "data": {"server_time": now, "plans": [], "balances": []}}


def _bal_active(now=ACTIVE_NOW, status="active", starts=START, ends=END):
    return {"code": 0, "data": {
        "server_time": now,
        "plans": [{"user_plan_id": "up1", "plan_id": "zcode-v3-start-plan-1103",
                   "name": "ZCODE GLOBAL BUILD", "status": status,
                   "starts_at": starts, "ends_at": ends}],
        "balances": [{"bucket_id": "b1", "user_plan_id": "up1",
                      "plan_id": "zcode-v3-start-plan-1103",
                      "show_name": "GLM-5.3-Flash", "meter": "token",
                      "capabilities": ["model:glm-5.3-flash"],
                      "total_units": 300000000, "used_units": 1000000,
                      "remaining_units": 299000000,
                      "expires_at": ends}],
    }}


class _Base(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.bal = _bal_empty()
        self.touch = _touch_empty()

        def fake_req(token, path, method="GET", body=None, secret="", timeout=25):
            self.calls.append((path, method))
            if path.startswith(z.BALANCE_PATH):
                return 200, self.bal
            if path.startswith(z.TOUCH_PATH):
                return 200, self.touch
            return 200, {"code": 0, "data": {}}

        self.patcher = mock.patch.object(z, "_req", side_effect=fake_req)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def read(self):
        return z.read_account("13800138000", {"token": "jwt", "secret": "s", "user_id": "u1"})


class TestHeadersAndEndpoints(_Base):
    def test_version_header_and_ua(self):
        h = z._hdr("jwt", "s")
        self.assertEqual(h["X-ZCode-App-Version"], "4.2.1")
        self.assertEqual(h["User-Agent"], "ZCode/4.2.1")
        self.assertIn(h["X-Client-Language"], ("zh-CN", "en-US"))

    def test_only_balance_and_touch_are_called(self):
        self.read()
        paths = [p for p, _ in self.calls]
        self.assertEqual(len(paths), 2)
        self.assertTrue(paths[0].startswith(z.BALANCE_PATH), paths)
        self.assertTrue(paths[1].startswith(z.TOUCH_PATH), paths)
        self.assertFalse(any(z.CURRENT_PATH in p or z.PREVIEW_PATH in p for p in paths))
        self.assertFalse(any(m != "GET" for _, m in self.calls))

    def test_seq_is_monotonic_not_paging(self):
        self.read()
        first = self.calls[1][0]
        self.read()
        second = self.calls[3][0]
        self.assertIn("seq=", first)
        self.assertIn("seq=", second)
        n1 = int(first.split("seq=")[1])
        n2 = int(second.split("seq=")[1])
        self.assertEqual(n2, n1 + 1)


class TestTouchParsing(_Base):
    def test_banner_schema_plan_id_and_grant(self):
        t = z._parse_touch(_banner(ACTIVE_NOW))
        self.assertEqual(len(t["plans"]), 1)
        p = t["plans"][0]
        self.assertEqual(p["plan_id"], "zcode-v3-start-plan-1103")
        self.assertEqual(p["name"], "ZCODE GLOBAL BUILD")
        self.assertEqual(p["grant_units"], 300000000)
        self.assertEqual(p["window"], "active")
        self.assertEqual(p["window_text"], "11-03 19:00 → 11-04 09:00 CST")
        self.assertEqual(t["deliveries"][0]["resource_position"], "banner")

    def test_upcoming_uses_upstream_timestamp(self):
        t = z._parse_touch(_banner(UPCOMING_NOW))
        self.assertEqual(t["plans"][0]["window"], "upcoming")

    def test_expired_window(self):
        t = z._parse_touch(_banner(EXPIRED_NOW))
        self.assertEqual(t["plans"][0]["window"], "expired")

    def test_legacy_dataless_response_is_not_a_crash(self):
        # 旧接口现在恒回 code:0 无 data；新代码不再依赖它，也不该因此报错
        self.assertEqual(z._parse_touch({"code": 0, "msg": "", "logid": "x"})["plans"], [])
        self.assertEqual(z._parse_balance({"code": 0, "msg": "", "logid": "x"})["state"], "none")


class TestBalanceAndStates(_Base):
    def test_active_balance_maps_to_credits(self):
        self.bal = _bal_active()
        a = self.read()
        self.assertTrue(a["ok"])
        self.assertEqual(a["credits"]["total"], 300000000)
        self.assertEqual(a["credits"]["remain"], 299000000)
        self.assertEqual(a["extra"]["quota_text"], "2.99 亿")
        self.assertEqual(a["extra"]["credit_unit"], "Token")
        self.assertTrue(a["signed_today"])
        self.assertEqual(a["extra"]["gift_state"], "active")
        self.assertEqual(a["extra"]["daily_status"], "已领·生效中")
        self.assertEqual(a["extra"]["window_text"], "11-03 19:00 → 11-04 09:00 CST")
        self.assertEqual(a["level"], "ZCode · ZCODE GLOBAL BUILD")

    def test_pending_plan_counts_as_claimed(self):
        self.bal = _bal_active(UPCOMING_NOW, status="pending")
        a = self.read()
        self.assertTrue(a["signed_today"])
        self.assertEqual(a["extra"]["gift_state"], "pending")
        self.assertEqual(a["extra"]["daily_status"], "已领·待生效")

    def test_expired_plan_buckets_excluded(self):
        self.bal = _bal_active(EXPIRED_NOW)
        a = self.read()
        self.assertEqual(a["credits"]["remain"], 0)
        self.assertFalse(a["signed_today"])
        self.assertEqual(a["extra"]["gift_state"], "expired")

    def test_claimable_banner_not_yet_claimed(self):
        self.touch = _banner(ACTIVE_NOW)
        a = self.read()
        self.assertEqual(a["extra"]["gift_state"], "claimable")
        self.assertFalse(a["signed_today"])
        self.assertTrue(a["extra"]["can_sign_in"])
        self.assertTrue(a["extra"]["captcha_required"])
        self.assertEqual(a["extra"]["claimable_count"], 1)
        self.assertEqual(a["extra"]["today_reward"], 300000000)
        self.assertEqual(a["extra"]["window_text"], "11-03 19:00 → 11-04 09:00 CST")

    def test_upcoming_banner(self):
        self.touch = _banner(UPCOMING_NOW)
        a = self.read()
        self.assertEqual(a["extra"]["gift_state"], "upcoming")
        self.assertEqual(a["extra"]["upcoming_count"], 1)
        self.assertFalse(a["signed_today"])

    def test_empty_feed_is_not_signed(self):
        # 旧代码：空 claimable+deliveries → signed_today=True（误报）
        a = self.read()
        self.assertFalse(a["signed_today"])
        self.assertEqual(a["extra"]["gift_state"], "none")
        self.assertEqual(a["extra"]["daily_status"], "暂无投放")
        self.assertIsNone(a["extra"]["quota_text"])

    def test_claimed_plan_wins_over_stale_banner(self):
        self.bal = _bal_active()
        self.touch = _banner(ACTIVE_NOW)
        a = self.read()
        self.assertTrue(a["signed_today"])
        self.assertEqual(a["extra"]["gift_state"], "active")

    def test_login_expired(self):
        def denied(token, path, method="GET", body=None, secret="", timeout=25):
            return 401, {"code": 401}
        with mock.patch.object(z, "_req", side_effect=denied):
            a = z.read_account("u", {"token": "jwt"})
        self.assertFalse(a["ok"])
        self.assertIn("登录态已失效", a["error"])


class TestRunTask(_Base):
    def task(self):
        return z.run_task("13800138000", {"token": "jwt", "secret": "s"}, "checkin")

    def test_claimable_is_manual_and_no_post(self):
        self.touch = _banner(ACTIVE_NOW)
        r = self.task()
        self.assertFalse(r["ok"])
        self.assertEqual(r["state"], "manual")
        self.assertIn("3007", r["msg"])
        self.assertIn("客户端", r["msg"])
        self.assertFalse(any(m != "GET" for _, m in self.calls), self.calls)

    def test_already_claimed(self):
        self.bal = _bal_active()
        r = self.task()
        self.assertTrue(r["ok"])
        self.assertEqual(r["state"], "already")
        self.assertFalse(any(m != "GET" for _, m in self.calls))

    def test_none_and_upcoming(self):
        self.assertEqual(self.task()["state"], "none")
        self.calls.clear()
        self.touch = _banner(UPCOMING_NOW)
        self.assertEqual(self.task()["state"], "upcoming")


class TestFailureAccuracy(unittest.TestCase):
    def test_429_is_not_reported_as_no_delivery(self):
        def limited(token, path, method="GET", body=None, secret="", timeout=25):
            if path.startswith(z.BALANCE_PATH):
                return 200, _bal_empty()
            return 429, {"raw": "rate limited"}

        with mock.patch.object(z, "_req", side_effect=limited):
            a = z.read_account("13800138000", {"token": "jwt", "secret": "s"})
            r = z.run_task("13800138000", {"token": "jwt", "secret": "s"}, "checkin")
        self.assertTrue(a["ok"])                       # 不是凭据异常
        self.assertFalse(a["signed_today"])
        self.assertEqual(a["extra"]["gift_state"], "error")
        self.assertIn("限流", a["extra"]["daily_status"])
        self.assertNotIn("暂无投放", a["extra"]["daily_status"])
        self.assertEqual(r["state"], "error")
        self.assertNotIn("暂无可领", r["msg"])


class TestHelpers(unittest.TestCase):
    def test_human(self):
        self.assertEqual(z._human(300000000), "3.00 亿")
        self.assertEqual(z._human(299000000), "2.99 亿")
        self.assertEqual(z._human(50000), "5.00 万")
        self.assertEqual(z._human(0), "0")

    def test_epoch_millis(self):
        self.assertEqual(z._epoch(START * 1000), START)
        self.assertEqual(z._epoch(str(START)), START)
        self.assertEqual(z._epoch(None), 0)


if __name__ == "__main__":
    unittest.main()
