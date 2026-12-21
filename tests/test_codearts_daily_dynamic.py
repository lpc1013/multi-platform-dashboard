# -*- coding: utf-8 -*-
"""CodeArts 每日签到的活动定位 / 金额取值不得写死（2026-12-21 事故回归）。

背景：上游把每日签到从 campaignId=1 /「每日签到领 1000 积分」改成
campaignId=34 /「每日签到领 50 积分」。旧实现三处写死：
  TASKS 标签固定「每日领取 1000 积分」、
  amount 兜底 `or 1000`、
  「其他活动」排除条件 `campaignId != 1`（导致 id=34 被当成其他活动重复列出）。
本测试用「上游未来任意改 id / 改金额」的合成响应，锁定：
  1. 能按 type=USER_LOGIN 找到每日签到（不依赖 campaignId==1）；
  2. today_reward 取 benefitAmount，绝不回退到 1000；
  3. 每日签到自身不出现在 other_campaigns 里。
不联网：_req / fetch_credits 全部打桩。
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import platforms.codearts as codearts

_ITEM_DAILY = {
    "campaignId": 34, "type": "USER_LOGIN", "title": "每日签到领50积分",
    "benefitAmount": 50, "benefitUnit": "CREDIT", "claimable": False,
    "status": "CONSUMED", "pendingCount": 0, "pendingTotalAmount": 0.0,
}
_ITEM_STUDENT = {
    "campaignId": 2, "type": "STUDENT_CERTIFIED", "title": "学生认证领积分",
    "benefitAmount": 4000, "benefitUnit": "CREDIT", "claimable": False,
    "status": "CONSUMED",
}


def _ent():
    return {"ak": "a", "sk": "s", "sts_token": "t",
            "expires_at": "2099-01-01T00:00:00Z"}


class TestCodeArtsDailyDynamic(unittest.TestCase):

    def _run_with(self, items, credits_ret=(None, "stub")):
        """打桩：delivery 返回 items / fetch_credits 返回给定值 / 永不续期。"""
        o_req, o_cred, o_ref = codearts._req, codearts.fetch_credits, codearts._refresh_if_needed
        o_pick_ref = codearts._refresh_if_needed

        def fake_req(ent, path, method="GET", query=None, body=None, **kw):
            if path == codearts.DELIVERY_PATH:
                return 200, {"data": {"items": items}}
            return 200, {}

        codearts._req = fake_req
        codearts.fetch_credits = lambda ent: credits_ret
        codearts._refresh_if_needed = lambda name, ent, allow_browser=True: True
        try:
            return codearts.read_account("t", _ent())
        finally:
            codearts._req = o_req
            codearts.fetch_credits = o_cred
            codearts._refresh_if_needed = o_pick_ref

    def test_dynamic_amount_and_id(self):
        r = self._run_with([_ITEM_DAILY, _ITEM_STUDENT])
        ex = r["extra"]
        self.assertTrue(r["ok"])
        # 金额必须来自接口 50，而不是旧的写死 1000
        self.assertEqual(ex["today_reward"], 50)
        self.assertEqual(ex["daily_status"], "CONSUMED")
        # 每日签到自身（id=34）不得再被列进「其他活动」
        other_ids = [c["id"] for c in ex["other_campaigns"]]
        self.assertNotIn(34, other_ids)
        self.assertIn(2, other_ids)

    def test_future_upstream_change_still_works(self):
        # 上游再改一次：campaignId=99 / 金额 20，看板仍应正确取值
        it = dict(_ITEM_DAILY, campaignId=99, benefitAmount=20,
                  title="每日签到领20积分", status="ELIGIBLE", claimable=True,
                  pendingTotalAmount=20.0)
        r = self._run_with([it, _ITEM_STUDENT])
        ex = r["extra"]
        self.assertEqual(ex["today_reward"], 20)
        self.assertTrue(ex["can_sign_in"])
        self.assertFalse(r["signed_today"])   # 可领 → 今日未签
        self.assertNotIn(99, [c["id"] for c in ex["other_campaigns"]])

    def test_missing_amount_does_not_fallback_to_1000(self):
        # 上游若不给 benefitAmount，today_reward 应为 None（前端不显示「+N 积分/天」），
        # 绝不能偷偷回退成 1000
        it = dict(_ITEM_DAILY, benefitAmount=None)
        r = self._run_with([it, _ITEM_STUDENT])
        self.assertIsNone(r["extra"]["today_reward"])

    def test_tasks_label_has_no_hardcoded_amount(self):
        label = codearts.TASKS[0]["label"]
        self.assertNotIn("1000", label)
        self.assertEqual(codearts.TASKS[0]["key"], "checkin")


if __name__ == "__main__":
    unittest.main()
