# -*- coding: utf-8 -*-
"""WorkBuddy 401 自愈与「状态未知」根因回归测试（2026-11-04）

背景：三个账号的 access_token 过期后上游全端点返回 HTTP 401，旧实现里的
fetch_state.getj 把非 200 压成 {}，read_account 于是把「登录态失效」渲染成
ok=True + 0 积分 + Buddy「状态未知」，前端看起来像功能没做而不是凭据过期。

本测试锁定三条不变量：
  1. 全端点 401 → 用 refresh_token 续期并重试一次，成功后 ok=True 且落盘
  2. 续期失败 / 无 refresh_token → ok=False，error 必须点明 401 与重新登录
  3. travel 接口非 200 → buddy.state == "read_error"（不得混同 unknown）
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import platforms.workbuddy as wb  # noqa: E402
import secret_box  # noqa: E402


def _ok_payload(travel_state="idle", travel_http=200):
    """一组「正常」的端点返回：{key: (http, json)}。"""
    return {
        "resource": (200, {"code": 0, "data": {"Response": {"Data": {"Package": []}}}}),
        "summary": (200, {"code": 0, "data": {}}),
        "status": (200, {"code": 0, "data": {"today_checked_in": True, "streak_days": 3}}),
        "prof": (200, {"code": 0, "data": {"level": 7}}),
        "energy": (200, {"code": 0, "data": {"balance": 12}}),
        "travel": (travel_http, {"code": 0, "data": {"state": travel_state}} if travel_http == 200 else {}),
    }


ALL_401 = {k: (401, {}) for k in ("resource", "summary", "status", "prof", "energy", "travel")}


class ReadAccountBase(unittest.TestCase):
    def setUp(self):
        self.ent = {"access_token": "expired-at", "refresh_token": "valid-rt", "phone": "13800000000"}
        # 默认不落盘：_persist_token 指向不存在的路径（除非用例显式覆盖）
        p = mock.patch.object(wb.fs, "_store_candidates", return_value=[])
        p.start()
        self.addCleanup(p.stop)

    def _patch_reads(self, *seq):
        """按调用顺序返回多组端点结果（第一次 / 续期后第二次）。"""
        return mock.patch.object(wb, "_read_all", side_effect=list(seq))


class TestRenewOn401(ReadAccountBase):
    def test_401_then_renew_success(self):
        with self._patch_reads(ALL_401, _ok_payload("arrived")), \
             mock.patch.object(wb, "_renew", return_value="fresh-at") as m_renew:
            r = wb.read_account("acct", self.ent)
        m_renew.assert_called_once()
        self.assertTrue(r["ok"])
        self.assertEqual(r["buddy"]["state"], "arrived")
        self.assertNotIn("error", r)

    def test_401_renew_failed_marks_error(self):
        with self._patch_reads(ALL_401), \
             mock.patch.object(wb, "_renew", return_value=None):
            r = wb.read_account("acct", self.ent)
        self.assertFalse(r["ok"])
        self.assertIn("401", r["error"])
        self.assertIn("重新登录", r["error"])

    def test_401_after_renew_marks_error(self):
        """续期拿到新 token 但上游仍 401（账号被吊销）→ 必须报错而不是静默 0 积分。"""
        with self._patch_reads(ALL_401, ALL_401), \
             mock.patch.object(wb, "_renew", return_value="fresh-at"):
            r = wb.read_account("acct", self.ent)
        self.assertFalse(r["ok"])
        self.assertIn("401", r["error"])

    def test_no_token_at_all(self):
        with self._patch_reads():
            r = wb.read_account("acct", {"access_token": "", "refresh_token": ""})
        self.assertFalse(r["ok"])
        self.assertIn("凭据", r["error"])


class TestTravelReadError(ReadAccountBase):
    def test_travel_500_reports_read_error(self):
        with self._patch_reads(_ok_payload(travel_http=500)), \
             mock.patch.object(wb, "_renew") as m_renew:
            r = wb.read_account("acct", self.ent)
        m_renew.assert_not_called()          # 单个端点异常不应触发整号续期
        self.assertTrue(r["ok"])
        self.assertEqual(r["buddy"]["state"], "read_error")
        self.assertEqual(r["buddy"]["travel_http"], 500)

    def test_travel_ok_keeps_business_state(self):
        with self._patch_reads(_ok_payload("traveling")):
            r = wb.read_account("acct", self.ent)
        self.assertEqual(r["buddy"]["state"], "traveling")

    def test_idle_with_limit_becomes_done(self):
        payload = _ok_payload("idle")
        payload["travel"][1]["data"]["daily_limit_reached"] = True
        with self._patch_reads(payload):
            r = wb.read_account("acct", self.ent)
        self.assertEqual(r["buddy"]["state"], "done")


class TestPersistToken(ReadAccountBase):
    @unittest.skipUnless(os.name == "nt", "DPAPI 字段加密仅 Windows；Linux 上 secret_box 走明文存储，无 dpapi: 前缀")
    def test_persist_keeps_dpapi_encryption_and_identity(self):
        tmp = tempfile.mkdtemp(prefix="wbtest")
        path = os.path.join(tmp, "wb_login_result.json")
        plain = [{"phone": "13800000000", "access_token": "old-at", "refresh_token": "old-rt", "env_line": "cn"},
                 {"phone": "13900000000", "access_token": "other-at", "refresh_token": "other-rt"}]
        with open(path, "w", encoding="utf-8") as f:
            json.dump(secret_box.encrypt_obj(plain), f, ensure_ascii=False)

        with mock.patch.object(wb.fs, "_store_candidates", return_value=[path]):
            got = wb._persist_token("13800000000", {"phone": "13800000000"}, "new-at", "new-rt")

        self.assertEqual(got, path)
        raw = json.load(open(path, encoding="utf-8"))
        self.assertEqual(len(raw), 2)                       # 条目不增不减
        self.assertTrue(raw[0]["access_token"].startswith("dpapi:"))   # 仍加密
        self.assertEqual(raw[0]["phone"], "13800000000")    # 身份字段保持明文（多账号判定依赖它）
        self.assertIn("renewed_at", raw[0])
        dec = secret_box.decrypt_obj(raw)
        self.assertEqual(dec[0]["access_token"], "new-at")
        self.assertEqual(dec[0]["refresh_token"], "new-rt")
        self.assertEqual(dec[0]["env_line"], "cn")          # 其它字段原样保留
        self.assertEqual(dec[1]["access_token"], "other-at")  # 别的号不受影响


if __name__ == "__main__":
    unittest.main()
