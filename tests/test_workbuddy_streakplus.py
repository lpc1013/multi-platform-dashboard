# -*- coding: utf-8 -*-
"""WorkBuddy 连签+（抽奖 / 补签 / 领取连登奖励）回归测试（2026-12-01）

上游接口逆向自 88lin/workbuddy-auto-signin，端点已于当日用真实账号只读实测。
本测试锁定以下不变量（都是会造成真实损失/误报的点）：

  1. 补签只认「当月 + 今天之前 + 活动上线后 + score==0 + 未补过」，结构异常一律不猜
  2. 没有补签卡 / 没有断点时，绝不发写请求
  3. 连登奖励只对「非 claimed / 非 locked」的档位发兑换；403 未解锁是常态，不算失败
  4. tier 必须传档位标识（7d/14d/28d），传天数会被上游判 unknown tier
  5. 抽奖必须带 client_token（缺了上游直接 400）；次数为 0 时不发请求
  6. 实物奖要提示填写收件信息；次数用尽属于常态，不报失败
  7. 连签+ 主流程顺序固定为 补签 → 兑换 → 抽奖，且单段失败不影响其余段
  8. 快照解析认 tier_7d_status 命名，读不到时返回 None/read_error，不伪造状态
"""
import os
import sys
import unittest

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import platforms.workbuddy as wb  # noqa: E402


def _streak(days=5, cards=3, tiers=("locked", "locked", "locked"), makeup_dates=None):
    return {"code": 0, "data": {
        "streak": {"days": days, "month_total_days": days, "next_tier": "7d",
                   "next_tier_remaining": max(0, 7 - days),
                   "makeup_dates": makeup_dates or []},
        "makeup_cards": {"balance": cards, "max": 4},
        "redemption_status": {
            "tier_7d_status": tiers[0], "tier_14d_status": tiers[1],
            "tier_28d_status": tiers[2],
            "tiers": [{"tier": "7d", "days": 7, "credit": 0, "energy": 2, "cards": 1, "chances": 1},
                      {"tier": "14d", "days": 14, "credit": 50, "energy": 3, "cards": 1, "chances": 1},
                      {"tier": "28d", "days": 28, "credit": 150, "energy": 5, "cards": 1, "chances": 1}]},
        "launch_date": "2026-06-17",
    }}


def _heatmap(cells, today="2026-12-01"):
    return {"code": 0, "data": {"today": {"date": today},
                               "cells": [{"date": d, "score": s} for d, s in cells]}}


class FakeAPI:
    """按 (method, path) 返回预置响应，并记录全部调用。"""

    def __init__(self, routes):
        self.routes = routes      # {(method, path): (code, body) 或 [ .. ] 依次出队}
        self.calls = []

    def __call__(self, s, method, path, body=None, timeout=25):
        self.calls.append((method, path, body, timeout))
        v = self.routes.get((method, path))
        if v is None:
            return 404, {"code": 404, "msg": "not found"}
        if isinstance(v, list):
            return v.pop(0) if v else (500, {"msg": "exhausted"})
        return v

    def writes(self):
        return [c for c in self.calls if c[0] == "POST"]


class Base(unittest.TestCase):
    def setUp(self):
        self._orig_api = wb.api_raw
        self._orig_hist = wb._hist_path
        wb._hist_path = lambda: None          # 测试不落盘留痕

    def tearDown(self):
        wb.api_raw = self._orig_api
        wb._hist_path = self._orig_hist

    def use(self, routes):
        self.fake = FakeAPI(routes)
        wb.api_raw = self.fake
        return self.fake


class TestMakeupCandidates(Base):
    def test_picks_breaks_in_current_month_only(self):
        streak = _streak(days=5)
        hm = _heatmap([("2026-11-30", 0),    # 上个月：不补
                       ("2026-07-01", 0),    # 当月但很久以前（仍属当月之外）→ 不补
                       ("2026-12-03", 0),    # 未来：不补
                       ("2026-12-01", 0),    # 今天：不补
                       ("2026-11-29", 0),
                       ("2026-12-02", 0)])
        # 用当月日期重排：today=2026-12-10，候选应为 12-05/12-03/12-02（score 0）
        streak["data"]["launch_date"] = "2026-06-17"
        hm = _heatmap([("2026-11-30", 0), ("2026-12-02", 0), ("2026-12-03", 0),
                       ("2026-12-05", 0), ("2026-12-07", 3), ("2026-12-10", 0),
                       ("2026-12-11", 0)], today="2026-12-10")
        got = wb._makeup_candidates(streak, hm)
        self.assertEqual(got, ["2026-12-05", "2026-12-03", "2026-12-02"])

    def test_excludes_already_made_up(self):
        streak = _streak(days=5, makeup_dates=["2026-12-03"])
        hm = _heatmap([("2026-12-02", 0), ("2026-12-03", 0)], today="2026-12-10")
        self.assertEqual(wb._makeup_candidates(streak, hm), ["2026-12-02"])

    def test_excludes_days_before_launch(self):
        streak = _streak(days=5)
        streak["data"]["launch_date"] = "2026-12-04"
        hm = _heatmap([("2026-12-02", 0), ("2026-12-05", 0)], today="2026-12-10")
        self.assertEqual(wb._makeup_candidates(streak, hm), ["2026-12-05"])

    def test_malformed_structures_return_empty(self):
        for bad_streak, bad_hm in (
            ({}, _heatmap([])),
            ({"data": {"streak": {}}}, _heatmap([])),
            (_streak(), {"data": {"cells": []}}),                       # 缺 today
            (_streak(), {"data": {"today": {"date": "x"}, "cells": []}}),  # 日期非法
            (_streak(), {"data": {"today": {"date": "2026-12-10"},
                                  "cells": [{"date": "2026-12-02", "score": -1}]}}),
        ):
            self.assertEqual(wb._makeup_candidates(bad_streak, bad_hm), [], (bad_streak, bad_hm))


class TestMakeupOp(Base):
    def test_no_cards_no_write(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(cards=0))})
        ok, msg = wb._op_makeup(None)
        self.assertTrue(ok)
        self.assertIn("没有补签卡", msg)
        self.assertEqual(self.fake.writes(), [])            # 连 heatmap 都不该打

    def test_no_break_no_write(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(cards=2)),
                  ("GET", wb.GROWTH + "/heatmap"): (200, _heatmap([("2026-11-05", 0)]))})
        ok, msg = wb._op_makeup(None)
        self.assertTrue(ok)
        self.assertIn("无断登", msg)
        self.assertEqual(self.fake.writes(), [])

    def test_uses_cards_up_to_limit_with_target_date(self):
        cells = [("2026-12-%02d" % d, 0) for d in range(5, 15)]      # 10 个断点（当月、今天之前）
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(cards=3)),
                  ("GET", wb.GROWTH + "/heatmap"): (200, _heatmap(cells, today="2026-12-20")),
                  ("POST", wb.GROWTH + "/makeup-cards/use"):
                      [(200, {"code": 0, "data": {"makeup_cards": {"balance": 2}}}),
                       (200, {"code": 0, "data": {"makeup_cards": {"balance": 1}}}),
                       (200, {"code": 0, "data": {"makeup_cards": {"balance": 0}}})]})
        ok, msg = wb._op_makeup(None)
        self.assertTrue(ok, msg)
        writes = self.fake.writes()
        self.assertEqual(len(writes), 3)
        self.assertTrue(all(w[1] == wb.GROWTH + "/makeup-cards/use" for w in writes))
        self.assertEqual([w[2]["target_date"] for w in writes],
                         ["2026-12-14", "2026-12-13", "2026-12-12"])   # 最近断点优先
        self.assertIn("剩 0 张卡", msg)

    def test_already_broken_race_is_not_failure(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(cards=2)),
                  ("GET", wb.GROWTH + "/heatmap"): (200, _heatmap([("2026-12-19", 0)], today="2026-12-20")),
                  ("POST", wb.GROWTH + "/makeup-cards/use"):
                      (400, {"code": 400, "msg": "date is not broken, no makeup needed"})})
        ok, msg = wb._op_makeup(None)
        self.assertTrue(ok, msg)
        self.assertEqual(len(self.fake.writes()), 1)      # 确认真的走到了写请求


class TestRedeemOp(Base):
    def _summary(self, **kw):
        base = {"code": 0, "data": {"starter_status": "locked", "advanced_status": "locked",
                                    "legendary_status": "locked"}}
        base["data"].update(kw)
        return base

    def test_all_locked_no_write(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(days=3)),
                  ("GET", wb.GROWTH + "/redeem/summary"): (200, self._summary())})
        ok, msg = wb._op_redeem(None)
        self.assertTrue(ok, msg)
        self.assertEqual(self.fake.writes(), [])

    def test_claims_only_unclaimed_tier_with_tier_id(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(days=7, tiers=("available", "locked", "claimed"))),
                  ("GET", wb.GROWTH + "/redeem/summary"):
                      (200, self._summary(starter_status="available", legendary_status="claimed")),
                  ("POST", wb.GROWTH + "/redeem"):
                      (200, {"code": 0, "data": {"credit_granted": 0, "energy_granted": 2,
                                                 "cards_granted": 1, "chances_granted": 1}})})
        ok, msg = wb._op_redeem(None)
        self.assertTrue(ok, msg)
        writes = self.fake.writes()
        self.assertEqual(len(writes), 1, writes)
        self.assertEqual(writes[0][2]["tier"], "7d")          # 档位标识，不是天数
        self.assertTrue(str(writes[0][2]["client_token"]).startswith("u-"))
        self.assertIn("入门档", msg)
        self.assertIn("+2 能量", msg)

    def test_403_locked_tier_is_normal(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(days=7)),
                  ("GET", wb.GROWTH + "/redeem/summary"): (200, self._summary(starter_status="available")),
                  ("POST", wb.GROWTH + "/redeem"): (403, {"code": 403, "msg": "streak days not enough"})})
        ok, msg = wb._op_redeem(None)
        self.assertTrue(ok, msg)
        self.assertIn("未解锁", msg)


class TestDrawOp(Base):
    def test_zero_chance_no_write(self):
        self.use({("GET", wb.GROWTH + "/lottery/chances"): (200, {"code": 0, "data": {"balance": 0}})})
        ok, msg = wb._op_draw(None)
        self.assertTrue(ok)
        self.assertIn("无抽奖机会", msg)
        self.assertEqual(self.fake.writes(), [])

    def test_draws_all_chances_with_client_token(self):
        self.use({("GET", wb.GROWTH + "/lottery/chances"): (200, {"code": 0, "data": {"balance": 2}}),
                  ("POST", wb.GROWTH + "/lottery/draw"):
                      [(200, {"code": 0, "data": {"prize_name": "10 积分"}}),
                       (200, {"code": 0, "data": {"prize_name": "冰箱贴", "need_address": True}})]})
        ok, msg = wb._op_draw(None)
        self.assertTrue(ok, msg)
        writes = self.fake.writes()
        self.assertEqual(len(writes), 2)
        self.assertTrue(all(w[2].get("client_token", "").startswith("u-") for w in writes))
        self.assertIn("10 积分", msg)
        self.assertIn("冰箱贴", msg)
        self.assertIn("收件信息", msg)

    def test_draw_capped_by_limit(self):
        self.use({("GET", wb.GROWTH + "/lottery/chances"): (200, {"code": 0, "data": {"balance": 99}}),
                  ("POST", wb.GROWTH + "/lottery/draw"):
                      (200, {"code": 0, "data": {"prize_name": "6 积分"}})})
        wb._op_draw(None)
        self.assertEqual(len(self.fake.writes()), wb.DRAW_MAX)

    def test_no_chance_message_is_not_failure(self):
        self.use({("GET", wb.GROWTH + "/lottery/chances"): (200, {"code": 0, "data": {"balance": 1}}),
                  ("POST", wb.GROWTH + "/lottery/draw"):
                      (400, {"code": 400, "msg": "insufficient lottery chance balance"})})
        ok, msg = wb._op_draw(None)
        self.assertTrue(ok, msg)


class TestStreakPlusFlow(Base):
    def test_order_is_makeup_redeem_draw(self):
        order = []
        orig = (wb._op_makeup, wb._op_redeem, wb._op_draw)

        def mk(tag):
            def f(s):
                order.append(tag)
                return True, tag
            return f
        try:
            wb._op_makeup, wb._op_redeem, wb._op_draw = mk("makeup"), mk("redeem"), mk("draw")
            r = wb.do_streakplus(None, "all")
        finally:
            wb._op_makeup, wb._op_redeem, wb._op_draw = orig
        self.assertEqual(order, ["makeup", "redeem", "draw"])
        self.assertTrue(r["ok"])
        self.assertEqual(r["msg"], "makeup；redeem；draw")

    def test_one_failure_does_not_block_rest(self):
        orig = (wb._op_makeup, wb._op_redeem, wb._op_draw)
        try:
            wb._op_makeup = lambda s: (False, "补签失败")
            wb._op_redeem = lambda s: (True, "兑换跳过")
            wb._op_draw = lambda s: (True, "抽中 1 积分")
            r = wb.do_streakplus(None, "all")
        finally:
            wb._op_makeup, wb._op_redeem, wb._op_draw = orig
        self.assertFalse(r["ok"])
        self.assertIn("抽中 1 积分", r["msg"])

    def test_single_mode_runs_only_that_step(self):
        calls = []
        orig = (wb._op_makeup, wb._op_redeem, wb._op_draw)
        try:
            wb._op_makeup = lambda s: (calls.append("m"), (True, "m"))[1]
            wb._op_redeem = lambda s: (calls.append("r"), (True, "r"))[1]
            wb._op_draw = lambda s: (calls.append("d"), (True, "d"))[1]
            wb.do_streakplus(None, "draw")
        finally:
            wb._op_makeup, wb._op_redeem, wb._op_draw = orig
        self.assertEqual(calls, ["d"])


class TestReadState(Base):
    def test_parses_status_and_skips_heatmap_without_cards(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(days=1, cards=0, tiers=("claimed", "locked", "locked"))),
                  ("GET", wb.GROWTH + "/lottery/chances"): (200, {"code": 0, "data": {"balance": 3}})})
        sp = wb.read_streak_state(None, "acct")
        self.assertEqual(sp["days"], 1)
        self.assertEqual(sp["cards"], 0)
        self.assertEqual(sp["chances"], 3)
        self.assertEqual(sp["claimable"], [])
        self.assertEqual([t["status"] for t in sp["tiers"]], ["claimed", "locked", "locked"])
        self.assertEqual(sp["makeup_candidates"], [])
        self.assertFalse([c for c in self.fake.calls if "heatmap" in c[1]])

    def test_claimable_detected(self):
        self.use({("GET", wb.GROWTH + "/streak"): (200, _streak(days=14, cards=1, tiers=("claimed", "available", "locked"))),
                  ("GET", wb.GROWTH + "/lottery/chances"): (200, {"code": 0, "data": {"balance": 0}}),
                  ("GET", wb.GROWTH + "/heatmap"): (200, _heatmap([]))})
        sp = wb.read_streak_state(None, "acct")
        self.assertEqual(sp["claimable"], ["14d"])

    def test_upstream_error_returns_none(self):
        self.use({("GET", wb.GROWTH + "/streak"): (401, {"code": 401})})
        self.assertIsNone(wb.read_streak_state(None, "acct"))


class TestRunTaskDispatch(Base):
    def test_task_keys_dispatch(self):
        seen = []
        orig = wb.do_streakplus
        orig_alive = wb._ensure_alive
        orig_token = wb._ensure_token
        try:
            wb._ensure_token = lambda ent: "at"
            wb._ensure_alive = lambda name, ent, s: s
            wb.do_streakplus = lambda s, mode="all": (seen.append(mode), {"ok": True, "msg": mode})[1]
            for key, mode in (("streakplus", "all"), ("streak_makeup", "makeup"),
                              ("streak_redeem", "redeem"), ("streak_draw", "draw")):
                r = wb.run_task("acct", {"access_token": "at"}, key)
                self.assertTrue(r["ok"])
        finally:
            wb.do_streakplus = orig
            wb._ensure_alive = orig_alive
            wb._ensure_token = orig_token
        self.assertEqual(seen, ["all", "makeup", "redeem", "draw"])

    def test_streakplus_in_tasks(self):
        keys = [t["key"] for t in wb.TASKS]
        self.assertIn("streakplus", keys)
        self.assertEqual(keys[-1], "streakplus")     # 排在列表末尾 → 任务条落在「每日抽奖」之后


if __name__ == "__main__":
    unittest.main(verbosity=2)
