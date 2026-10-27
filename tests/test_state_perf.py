# -*- coding: utf-8 -*-
"""看板「刷新 / 一键执行」性能不变式（2026-10-27 性能改造）。

覆盖三件必须守住的事：
  1. OfficeACE 过期凭据 **不得**在状态读取里同步续期（实测曾把一次刷新拖到 77.2s）；
  2. tasks._collect_pids 单账号软超时：卡住的号到点就收，用上一轮快照兜底；
  3. collect_state(force=True) 与后台 SWR 共用单飞：同一时刻只跑一份全量采集。
运行：python -m unittest tests.test_state_perf   （用 pythoncore-3.14-64，全程无网络）
"""
import os
import sys
import time
import threading
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import platforms.officeace as po          # noqa: E402
import tasks                              # noqa: E402


class TestOfficeAceReadNeverBlocks(unittest.TestCase):
    """read_account 过期 → 立即返回占位 + 后台续期，绝不同步等 25+35+24s。"""

    def setUp(self):
        po._BG_RUNNING.clear()
        po._BG_COOL.clear()
        po._refresh_fail.clear()

    def _ent(self):
        return {"ak": "a", "sk": "s", "sts_token": "t", "project_id": "p",
                "expires_at": "2020-01-01T00:00:00.000Z", "phone": "13800000000"}

    def test_expired_returns_fast_and_kicks_bg(self):
        started = threading.Event()

        def slow_refresh(name, ent, quick=False):
            started.set()
            time.sleep(0.2)
            return True, "已自动续期至 2030-01-01"

        with mock.patch.object(po, "try_refresh", slow_refresh):
            t0 = time.time()
            res = po.read_account("n", self._ent())
            cost = time.time() - t0
            self.assertLess(cost, 0.5, "过期凭据不得同步续期（实测旧逻辑最长 84s）")
            self.assertFalse(res["ok"])
            self.assertTrue(res["extra"].get("expired"))
            self.assertIn("后台", res["error"])
            self.assertTrue(started.wait(3.0), "必须真的排上后台续期")
        # 后台线程结束后应留下 120s 成功冷却
        for _ in range(50):
            if po.bg_renew_state("n").get("cool_left"):
                break
            time.sleep(0.05)
        st = po.bg_renew_state("n")
        self.assertFalse(st.get("running"))
        self.assertGreater(st.get("cool_left") or 0, 60)

    def test_kick_is_single_flight(self):
        calls = []

        def slow_refresh(name, ent, quick=False):
            calls.append(name)
            time.sleep(0.4)
            return False, "fail"

        with mock.patch.object(po, "try_refresh", slow_refresh):
            self.assertTrue(po._kick_bg_renew("n", self._ent()))
            self.assertTrue(po._kick_bg_renew("n", self._ent()))   # 已在跑 → 直接 True，不再起线程
            time.sleep(0.9)
        self.assertEqual(calls, ["n"], "同号续期必须单飞")


class TestCollectSoftTimeout(unittest.TestCase):
    """单账号读超时：到点收工，用上一轮快照兜底并标 stale_read。"""

    def setUp(self):
        self._old_timeout = tasks._SOFT_TIMEOUT
        self._old_cache = dict(tasks._state_cache)
        tasks._SOFT_TIMEOUT = 0.3

    def tearDown(self):
        tasks._SOFT_TIMEOUT = self._old_timeout
        tasks._state_cache.update(self._old_cache)

    def test_slow_account_falls_back_to_prev_snapshot(self):
        tasks._state_cache.update(at=0, data={"platforms": {"fake": {"accounts": [
            {"name": "A", "ok": True, "credits": {"remain": 42}}]}}})
        fake = type(sys)("platforms.fake")
        fake.load_accounts = lambda: {"A": {}}
        fake.BLABEL = "Fake"
        fake.LABEL = "Fake"
        fake.TASKS = []

        def slow_read(name, ent):
            time.sleep(2.5)
            return {"name": name, "ok": True, "credits": {"remain": 999}}

        fake.read_account = slow_read
        with mock.patch.dict(tasks.PLATFORMS, {"fake": fake}):
            t0 = time.time()
            pinfos = tasks._collect_pids(["fake"])
            cost = time.time() - t0
        acct = pinfos["fake"]["accounts"][0]
        self.assertLess(cost, 1.5, "软超时后必须立刻返回，不等满 5s")
        self.assertEqual(acct["credits"]["remain"], 42, "超时账号应沿用上一轮快照")
        self.assertTrue(acct.get("stale_read"))


class TestFullCollectSingleFlight(unittest.TestCase):
    """force 全量刷新与后台 SWR 互斥：并发两个 force 只允许跑一份采集。"""

    def test_concurrent_force_runs_one_collect(self):
        calls = []
        fake_pinfos = {"fake": {"id": "fake", "label": "Fake", "tasks": [],
                                "has_credentials": True, "accounts": []}}

        def counting(pids):
            calls.append(tuple(pids))
            time.sleep(0.3)
            return fake_pinfos

        with mock.patch.object(tasks, "_collect_pids", counting), \
                mock.patch.object(tasks, "_save_disk_snapshot", lambda out: None):
            tasks._state_cache.update(at=0, data=None)
            ts = [threading.Thread(target=tasks.collect_state, kwargs={"force": True})
                  for _ in range(2)]
            t0 = time.time()
            [t.start() for t in ts]
            [t.join(30) for t in ts]
            cost = time.time() - t0
        self.assertEqual(len(calls), 1, "第二份全量采集应复用在跑的那次结果")
        self.assertLess(cost, 20)


if __name__ == "__main__":
    unittest.main()
