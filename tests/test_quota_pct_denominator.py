# -*- coding: utf-8 -*-
"""额度百分比分母口径：分母=历史累计获得，不是「当前余额」（2026-12-21 用户反馈）。

现象：反代面板上小浣熊/千问办公的额度百分比恒为 100%，原因是平台适配器把
`credits.total` 直接设成了 `remain`（分子==分母 ⇒ 恒 100%）。用户约定：
  百分比 = 现在拥有 ÷ 历史累计获得（一直往上累加，历史最大=100%），
与过期/月度无关；拿不到历史累计时不能拿余额冒充分母。
断言：raccoon 用 income 流水累加当分母（ledger）；无流水才 fallback；
qwenwork 用 /user/v2/wallets 历史钱包按官方发放规则汇总当分母（wallets）；
拿不到历史才 fallback、pct 置 None（不显示假的 100%）。
"""
import os
import sys
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)
sys.argv = [sys.argv[0]]          # registry.PORT 会把 argv[1] 当端口，清掉测试参数

import platforms.raccoon as raccoon       # noqa: E402
import platforms.qwenwork as qwenwork     # noqa: E402
import webapi as _webapi                  # noqa: E402


class TestRaccoonDenominator(unittest.TestCase):
    """raccoon：分母 = income 流水逐笔发放之和（不是余额）。"""

    def test_total_is_granted_not_balance(self):
        orig_bal, orig_bills, orig_set = (
            raccoon._balance, raccoon._income_bills_all, raccoon._setting)
        orig_req, orig_user = raccoon._req, None
        # 余额 3208，但历史发放 300+300+3000=3600 → 真实占比 89%
        raccoon._balance = lambda ent: ({"available_points": 3208,
                                        "daily_points": 208, "reward_points": 3000,
                                        "monthly_points": 0, "topup_points": 0}, None)
        raccoon._income_bills_all = lambda ent, **kw: [
            {"points": 300}, {"points": 300}, {"points": 3000}]
        raccoon._setting = lambda ent: ({"daily_point_claim": {"status": "claimed"}}, None)

        def fake_req(method, path, token="", body=None, **kw):
            return 200, {"data": {"nickname": "t", "phone": "13800000000"}}
        raccoon._req = fake_req
        try:
            r = raccoon.read_account("t", {"token": "x"})
        finally:
            raccoon._balance, raccoon._income_bills_all = orig_bal, orig_bills
            raccoon._setting, raccoon._req = orig_set, orig_req
        c = r["credits"]
        self.assertEqual(c["total"], 3600)      # 分母 = 历史累计发放
        self.assertEqual(c["remain"], 3208)
        self.assertEqual(c["granted"], 3600)
        self.assertEqual(c["total_src"], "ledger")
        self.assertNotEqual(round(c["remain"] * 100 / c["total"]), 100)  # 不是 100%

    def test_no_ledger_falls_back_but_marks_source(self):
        orig_bal, orig_bills, orig_set, orig_req = (
            raccoon._balance, raccoon._income_bills_all, raccoon._setting, raccoon._req)
        raccoon._balance = lambda ent: ({"available_points": 500}, None)
        raccoon._income_bills_all = lambda ent, **kw: []
        raccoon._setting = lambda ent: ({"daily_point_claim": {"status": "claimed"}}, None)

        def fake_req(method, path, token="", body=None, **kw):
            return 200, {"data": {"nickname": "t"}}
        raccoon._req = fake_req
        try:
            r = raccoon.read_account("t", {"token": "x"})
        finally:
            raccoon._balance, raccoon._income_bills_all = orig_bal, orig_bills
            raccoon._setting, raccoon._req = orig_set, orig_req
        c = r["credits"]
        self.assertEqual(c["total_src"], "fallback")
        self.assertEqual(c["total"], 500)       # 退化：分母=余额
        self.assertEqual(c["extra"] if "extra" in c else r["extra"]["total_src"], "fallback")


class TestQwenworkDenominator(unittest.TestCase):
    """qwenwork：分母 = /user/v2/wallets 历史钱包按官方发放规则汇总；无历史才 fallback。"""

    def test_wallets_history_used_as_denominator(self):
        """有 active/expired 钱包 → 分母=发放额汇总（不是余额）。"""
        orig_bal, orig_wal, orig_plan, orig_v2 = (
            qwenwork._balance, qwenwork._wallets, qwenwork._plan_name, qwenwork._wallets_v2)
        qwenwork._balance = lambda tok: (235.0, None)
        qwenwork._wallets = lambda tok: ({
            "active_wallets": {"wallets": [{"balance": 235.0}]},
            "monthly_credits": {"total_balance": 235.0},
            "longterm_credits": {"total_balance": 0},
        }, None)
        qwenwork._wallets_v2 = lambda tok, lc="active": (
            ([{"period_type": "monthly_credits", "source": "monthly_gift",
               "balance": "35.0", "valid_from": "2026-11-30T16:00:00Z"}]
             if lc == "active" else
             [{"period_type": "longterm_credits", "source": "user_registration",
               "balance": "0", "valid_from": "2026-08-01T04:35:20Z"},
              {"period_type": "monthly_credits", "source": "monthly_gift",
               "balance": "0", "valid_from": "2026-10-31T16:00:00Z"}]),
            None)
        qwenwork._plan_name = lambda tok: "个人免费版"
        try:
            r = qwenwork.read_account("t", {"token": "x"})
        finally:
            qwenwork._balance, qwenwork._wallets = orig_bal, orig_wal
            qwenwork._plan_name = orig_plan
            qwenwork._wallets_v2 = orig_v2
        self.assertTrue(r["ok"])
        # 发放额 = 月赠100 + 月赠100 + 注册300 = 500（不是余额 235）
        self.assertEqual(r["credits"]["total"], 500.0)
        self.assertEqual(r["credits"]["total_src"], "wallets")

    def test_no_history_falls_back(self):
        """拿不到历史钱包 → 必须标 fallback（前端据此不显示 100%）。"""
        orig_bal, orig_wal, orig_plan, orig_v2 = (
            qwenwork._balance, qwenwork._wallets, qwenwork._plan_name, qwenwork._wallets_v2)
        qwenwork._balance = lambda tok: (235.0, None)
        qwenwork._wallets = lambda tok: ({
            "active_wallets": {"wallets": [{"balance": 235.0}]},
            "monthly_credits": {"total_balance": 235.0},
            "longterm_credits": {"total_balance": 0},
        }, None)
        qwenwork._wallets_v2 = lambda tok, lc="active": (None, "HTTP 500")
        qwenwork._plan_name = lambda tok: "个人免费版"
        try:
            r = qwenwork.read_account("t", {"token": "x"})
        finally:
            qwenwork._balance, qwenwork._wallets = orig_bal, orig_wal
            qwenwork._plan_name = orig_plan
            qwenwork._wallets_v2 = orig_v2
        self.assertTrue(r["ok"])
        self.assertEqual(r["credits"]["total_src"], "fallback")
        self.assertEqual(r["extra"]["total_src"], "fallback")


class TestPoolQuotaPct(unittest.TestCase):
    """webapi._pool_quota_compute：fallback 号的 pct 必须为 None（而非 100）。"""

    def test_fallback_row_has_null_pct(self):
        import types

        class _FakeMod:
            @staticmethod
            def read_account(nm, ent):
                return {"ok": True, "error": None, "signed_today": True, "level": "x",
                        "credits": {"remain": 500, "total": 500, "used": 0,
                                    "total_src": "fallback"},
                        "packages": [],
                        "extra": {"total_src": "fallback"}}

        import openai_proxy as ox
        H = _webapi.Handler
        resp = H._pool_quota_compute("qwenwork", "qwenwork", _FakeMod,
                                     {"a": {"x": 1}})
        row = resp["accounts"][0]
        self.assertTrue(row["ok"])
        self.assertEqual(row["total_src"], "fallback")
        self.assertIsNone(row["pct"])           # 绝不能是 100

    def test_ledger_row_keeps_pct(self):
        class _FakeMod:
            @staticmethod
            def read_account(nm, ent):
                return {"ok": True, "error": None, "signed_today": True, "level": "x",
                        "credits": {"remain": 3180, "total": 3600, "used": 420,
                                    "total_src": "ledger"},
                        "packages": [],
                        "extra": {"total_src": "ledger"}}

        import openai_proxy as ox
        H = _webapi.Handler
        resp = H._pool_quota_compute("raccoon", "raccoon", _FakeMod,
                                     {"a": {"x": 1}})
        row = resp["accounts"][0]
        self.assertEqual(row["total_src"], "ledger")
        self.assertEqual(row["pct"], 88)        # 3180/3600 = 88%


if __name__ == "__main__":
    unittest.main()
