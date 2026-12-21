# -*- coding: utf-8 -*-
"""千问办公「累计获得」口径：/user/v2/wallets 历史钱包 → 官方发放规则汇总。

背景（2026-12-21 用户反馈）：「千问办公那个也不对呀，怎么可能永远是百分百嘛，
肯定是我们获得的东西，它没有写上去而已啦」。实测确认：
  - /user/v2/quota 的 total/used 恒为 null（上游不提供累计）
  - 但桌面端 2.7.1 的 getPersonalWalletPage 调 GET https://qwenwork.cn/user/v2/wallets
    ?lifecycle=active|expired|upcoming，返回每笔钱包的 credit_name/period_type/
    source/balance/valid_from/valid_to（游标分页）。
  - expired 列表 = 曾发放、已到期/用完的额度批次，这就是「获得过的东西」。
  - 每笔只给 balance（发放额-已用），已用完(balance=0)无法反推 → 按官方个人版权益页
    的发放规则映射 source→发放额（注册300 / 月赠100 / 每日100 / 订阅500·2000·4000），
    命中才计入；未知活动（campaign_*）不编造，计入 granted_unknown。

不联网：_wallets_v2 / _balance / _wallets / _plan_name 全部打桩。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import platforms.qwenwork as qwenwork


class TestGrantRules(unittest.TestCase):
    """_grant_of_wallet：按 source 映射发放额，未知不编造。"""

    def test_official_sources(self):
        self.assertEqual(qwenwork._grant_of_wallet(
            {"source": "user_registration", "balance": "0"}), (300.0, "rule"))
        self.assertEqual(qwenwork._grant_of_wallet(
            {"source": "monthly_gift", "balance": "31.6203"}), (100.0, "rule"))
        self.assertEqual(qwenwork._grant_of_wallet(
            {"source": "daily_refresh", "balance": "100"}), (100.0, "rule"))

    def test_subscription_uses_plan_tier(self):
        self.assertEqual(qwenwork._grant_of_wallet(
            {"source": "subscription", "balance": "500"}), (500.0, "rule"))
        self.assertEqual(qwenwork._grant_of_wallet(
            {"source": "subscription", "balance": "0"}), (500.0, "rule"))

    def test_referral_unused_balance_is_grant(self):
        self.assertEqual(qwenwork._grant_of_wallet(
            {"source": "marketing:referral-bonus-ABC", "balance": "200"}), (200.0, "balance"))

    def test_unknown_campaign_not_fabricated(self):
        self.assertEqual(qwenwork._grant_of_wallet(
            {"source": "campaign_260803", "balance": "0"}), (None, "unknown"))


class TestGrantedFromWallets(unittest.TestCase):
    """_granted_from_wallets：active+expired 全量汇总。"""

    def test_sum_across_expired_and_active(self):
        items = [
            {"source": "monthly_gift", "balance": "31.6203"},      # 100
            {"source": "monthly_gift", "balance": "0"},             # 100 (11月已用完)
            {"source": "user_registration", "balance": "0"},        # 300 (已用完)
            {"source": "daily_refresh", "balance": "100"},          # 100
            {"source": "campaign_260803", "balance": "0"},          # unknown
        ]
        granted, unknown_n, src = qwenwork._granted_from_wallets(items)
        self.assertEqual(granted, 600.0)
        self.assertEqual(unknown_n, 1)
        self.assertEqual(src, "wallets")

    def test_empty_history_returns_none(self):
        granted, unknown_n, src = qwenwork._granted_from_wallets([])
        self.assertIsNone(granted)
        self.assertEqual(src, "none")


class TestReadAccountWalletsDenominator(unittest.TestCase):
    """read_account：有历史 → total=发放额汇总、total_src=wallets；无历史 → fallback。"""

    def _run(self, v2_map):
        orig = (qwenwork._balance, qwenwork._wallets, qwenwork._plan_name, qwenwork._wallets_v2)
        qwenwork._balance = lambda tok: (235.0, None)
        qwenwork._wallets = lambda tok: ({
            "active_wallets": {"wallets": [{"balance": 235.0}]},
            "monthly_credits": {"total_balance": 235.0},
            "longterm_credits": {"total_balance": 0},
        }, None)
        qwenwork._plan_name = lambda tok: "个人免费版"
        qwenwork._wallets_v2 = lambda tok, lc="active": v2_map.get(lc, ([], None))
        try:
            return qwenwork.read_account("t", {"token": "x"})
        finally:
            (qwenwork._balance, qwenwork._wallets,
             qwenwork._plan_name, qwenwork._wallets_v2) = orig

    def test_uses_wallet_history(self):
        r = self._run({
            "active": ([{"source": "monthly_gift", "balance": "35.0"}], None),
            "expired": ([{"source": "user_registration", "balance": "0"}], None),
        })
        self.assertTrue(r["ok"])
        self.assertEqual(r["credits"]["total"], 400.0)   # 月赠100 + 注册300
        self.assertEqual(r["credits"]["total_src"], "wallets")
        self.assertEqual(r["extra"]["granted_src"], "wallets")

    def test_no_history_falls_back(self):
        r = self._run({"active": (None, "HTTP 500"), "expired": (None, "HTTP 500")})
        self.assertTrue(r["ok"])
        self.assertEqual(r["credits"]["total_src"], "fallback")
        self.assertEqual(r["extra"]["total_src"], "fallback")


if __name__ == "__main__":
    unittest.main()
