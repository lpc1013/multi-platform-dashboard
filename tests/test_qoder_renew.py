# -*- coding: utf-8 -*-
"""Qoder CN 静默续期回归测试（2026-11-13）

背景：4 个账号的 dt- 令牌寿命 30 天，2026-11-12 晚集中到期；旧 qoder.py
没有 try_refresh，凭据里存着 drt- 却从不使用，导致 11-13 状态刷新时全掉。

本测试锁定以下不变量：
  1. 只在到期前 24h / 已到期时主动续期，绝不无脑消耗一次性 RT
  2. 续期响应必须同时含新 token 与新 refresh_token，且先落盘再更新内存
  3. 400/401/403 = 会话被拒，设冷却、不重试；缺失新 RT 也判失败
  4. 别的进程已续期（磁盘 RT 不同）→ 直接采用，绝不再打上游
  5. read_account / run_task 的 401 兜底只跑一次，刚续期仍 401 不二次消耗 RT
  6. 错误文案区分「可续期到期」与「凭据/会话被拒」
"""
import datetime
import os
import sys
import time
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import platforms.qoder as q  # noqa: E402


def _iso(days):
    return (datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


AUTH_ERR = (None, "活动列表查询失败（HTTP 401）：{'code': 'TOKEN_EXPIRE'}")
CAMPS_OK = {"uid": "u1", "campaigns": [
    {"actionType": "CLAIM_BENEFIT", "claimStatus": "CLAIMED",
     "campaignId": "c1", "benefit": {"amount": 100, "kind": "CREDITS"}}]}
CAMPS_CLAIMABLE = {"uid": "u1", "campaigns": [
    {"actionType": "CLAIM_BENEFIT", "claimStatus": "CLAIMABLE",
     "campaignId": "c1", "endAt": time.time() + 3600,
     "benefit": {"amount": 100, "kind": "CREDITS"}}]}


class Base(unittest.TestCase):
    def setUp(self):
        q._REFRESH_FAIL_UNTIL.clear()
        self.addCleanup(q._REFRESH_FAIL_UNTIL.clear)
        self.ent = {"token": "dt-old", "refresh_token": "drt-old",
                    "expires_at": _iso(-1), "user_id": "u1",
                    "phone": "13800000000"}
        # 双检读盘：默认与内存一致，不触发「别的进程已续期」分支
        p = mock.patch.object(q, "load_accounts",
                              return_value={"acct": dict(self.ent)})
        self.mock_load = p.start()
        self.addCleanup(p.stop)
        # 绝不让测试写真凭据文件
        p2 = mock.patch.object(q, "_persist", return_value=(True, "acct"))
        self.mock_persist = p2.start()
        self.addCleanup(p2.stop)


class TestNeedRenew(Base):
    def test_expired_needs_renew(self):
        self.assertTrue(q._need_renew({"expires_at": _iso(-1)}))

    def test_within_lead_needs_renew(self):
        self.assertTrue(q._need_renew({"expires_at": _iso(0.01)}))

    def test_far_away_no_renew(self):
        self.assertFalse(q._need_renew({"expires_at": _iso(10)}))

    def test_missing_exp_no_renew(self):
        self.assertFalse(q._need_renew({}))

    def test_valid_token_does_not_hit_upstream(self):
        self.ent["expires_at"] = _iso(10)
        with mock.patch.object(q, "_refresh_post") as m:
            ok, msg = q.try_refresh("acct", self.ent)
        self.assertTrue(ok)
        self.assertIn("无需续期", msg)
        m.assert_not_called()


class TestTryRefresh(Base):
    def test_success_rotates_rt_and_persists(self):
        resp = (200, {"token": "dt-new", "refresh_token": "drt-new",
                      "expires_in": 2592000,
                      "refresh_token_expires_at": "2027-11-13T00:00:00Z"})
        with mock.patch.object(q, "_refresh_post", return_value=resp) as m:
            ok, msg = q.try_refresh("acct", self.ent, force=True)
        self.assertTrue(ok)
        self.assertIn("已自动续期", msg)
        self.assertEqual(self.ent["token"], "dt-new")
        self.assertEqual(self.ent["refresh_token"], "drt-new")
        self.assertTrue(self.ent["expires_at"].startswith("20"))
        self.assertEqual(self.ent["refresh_token_expires_at"],
                         "2027-11-13T00:00:00Z")
        m.assert_called_once_with("drt-old")
        self.mock_persist.assert_called_once()

    def test_wrapped_data_payload(self):
        resp = (200, {"data": {"device_token": "dt-new",
                               "refresh_token": "drt-new",
                               "expires_at": _iso(30)}})
        with mock.patch.object(q, "_refresh_post", return_value=resp):
            ok, _ = q.try_refresh("acct", self.ent, force=True)
        self.assertTrue(ok)
        self.assertEqual(self.ent["token"], "dt-new")
        self.assertEqual(self.ent["refresh_token"], "drt-new")

    def test_missing_new_rt_is_failure(self):
        with mock.patch.object(q, "_refresh_post",
                               return_value=(200, {"token": "dt-new"})):
            ok, msg = q.try_refresh("acct", self.ent, force=True)
        self.assertFalse(ok)
        self.assertIn("自动续期失败", msg)
        self.assertEqual(self.ent["token"], "dt-old")   # 不污染 ent
        self.assertEqual(self.ent["refresh_token"], "drt-old")
        self.mock_persist.assert_not_called()

    def test_server_reject_sets_cooldown(self):
        with mock.patch.object(q, "_refresh_post",
                               return_value=(401, {"code": "TOKEN_EXPIRE"})) as m:
            ok, msg = q.try_refresh("acct", self.ent, force=True)
        self.assertFalse(ok)
        self.assertIn("会话已失效", msg)
        self.assertIn("acct", q._REFRESH_FAIL_UNTIL)
        # 冷却期内即便 force 也不打上游
        with mock.patch.object(q, "_refresh_post") as m2:
            ok2, msg2 = q.try_refresh("acct", self.ent, force=True)
        self.assertFalse(ok2)
        self.assertIn("冷却中", msg2)
        m2.assert_not_called()
        m.assert_called_once()

    def test_no_rt(self):
        self.ent["refresh_token"] = ""
        self.mock_load.return_value = {"acct": {"refresh_token": ""}}
        with mock.patch.object(q, "_refresh_post") as m:
            ok, msg = q.try_refresh("acct", self.ent, force=True)
        self.assertFalse(ok)
        self.assertIn("缺少 refresh_token", msg)
        m.assert_not_called()

    def test_memory_rt_missing_recovers_from_disk(self):
        """内存 ent 丢了 RT 但磁盘还有 → 从磁盘取回，不误报「需重新登录」。"""
        self.ent["refresh_token"] = ""
        with mock.patch.object(q, "_refresh_post") as m:
            ok, msg = q.try_refresh("acct", self.ent, force=True)
        self.assertTrue(ok)
        self.assertEqual(self.ent["refresh_token"], "drt-old")
        m.assert_not_called()

    def test_disk_already_newer_is_adopted(self):
        self.mock_load.return_value = {"acct": {
            "refresh_token": "drt-newer", "token": "dt-newer",
            "expires_at": _iso(30)}}
        with mock.patch.object(q, "_refresh_post") as m:
            ok, msg = q.try_refresh("acct", self.ent, force=True)
        self.assertTrue(ok)
        self.assertIn("其它进程", msg)
        self.assertEqual(self.ent["token"], "dt-newer")
        m.assert_not_called()
        self.mock_persist.assert_not_called()

    def test_persist_failure_keeps_emergency_copy(self):
        self.mock_persist.return_value = (False, "disk full")
        resp = (200, {"token": "dt-new", "refresh_token": "drt-new"})
        with mock.patch.object(q, "_refresh_post", return_value=resp), \
             mock.patch.object(q, "_emergency_backup",
                               return_value="E:/qoder_rt_emergency.json") as mb:
            ok, msg = q.try_refresh("acct", self.ent, force=True)
        self.assertTrue(ok)           # 内存仍可用
        self.assertIn("回写失败", msg)
        self.assertEqual(self.ent["refresh_token"], "drt-new")
        mb.assert_called_once()


class TestReadAccount(Base):
    def test_401_triggers_renew_and_retry(self):
        self.ent["expires_at"] = _iso(10)   # 未到期 → 靠 401 兜底
        def renew(name, ent, force=False):
            self.assertTrue(force)
            ent["token"] = "dt-new"
            return True, "已自动续期"
        with mock.patch.object(q, "_need_renew", return_value=False), \
             mock.patch.object(q, "try_refresh", side_effect=renew) as mr, \
             mock.patch.object(q, "_campaigns",
                               side_effect=[AUTH_ERR, (CAMPS_OK, None)]), \
             mock.patch.object(q, "_usage", return_value=None):
            r = q.read_account("acct", self.ent)
        self.assertTrue(r["ok"])
        self.assertTrue(r["extra"]["renewed"])
        mr.assert_called_once()

    def test_renew_failed_error_is_specific(self):
        self.ent["expires_at"] = _iso(10)
        with mock.patch.object(q, "_need_renew", return_value=False), \
             mock.patch.object(q, "try_refresh",
                               return_value=(False, "服务端拒绝续期（HTTP 401）")), \
             mock.patch.object(q, "_campaigns", return_value=AUTH_ERR):
            r = q.read_account("acct", self.ent)
        self.assertFalse(r["ok"])
        self.assertIn("自动续期失败", r["error"])
        self.assertIn("重新登录", r["error"])

    def test_already_renewed_does_not_consume_rt_twice(self):
        def renew(name, ent, force=False):
            ent["token"] = "dt-new"
            return True, "已自动续期"
        with mock.patch.object(q, "_need_renew", return_value=True), \
             mock.patch.object(q, "try_refresh", side_effect=renew) as mr, \
             mock.patch.object(q, "_campaigns", return_value=AUTH_ERR):
            r = q.read_account("acct", self.ent)
        mr.assert_called_once()       # 不得再 force 刷一次
        self.assertFalse(r["ok"])
        self.assertIn("账号可能被吊销", r["error"])


class TestRunTask(Base):
    def test_expired_renews_before_checkin(self):
        def renew(name, ent, force=False):
            ent["token"] = "dt-new"
            ent["expires_at"] = _iso(30)
            return True, "已自动续期"
        with mock.patch.object(q, "try_refresh", side_effect=renew) as mr, \
             mock.patch.object(q, "_campaigns",
                               return_value=(CAMPS_CLAIMABLE, None)), \
             mock.patch.object(q, "_req",
                               return_value=(200, {"data": {"amount": 100}})), \
             mock.patch.object(q.time, "sleep"):
            r = q.run_task("acct", self.ent, "checkin")
        self.assertTrue(r["ok"])
        self.assertIn("已领取", r["msg"])
        mr.assert_called_once()


if __name__ == "__main__":
    unittest.main()
