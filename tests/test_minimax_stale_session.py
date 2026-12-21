# -*- coding: utf-8 -*-
"""MiniMax 过期 v2 会话不再伪装成「第 4 个坏账号」（2026-11-05 回归）

现象：客户端退出 5 天后，v2 auth store 里遗留一条已过期 135h 的会话，
身份反查 401、本机 JWT 兜底失效 → load_accounts 用令牌尾号另建匿名卡
「MiniMax·g8AQYQ」，read_account 再报 401。实测该会话的 refresh_token 已
被轮换作废（400 invalid_grant），无法自愈，只能重新授权。

本测试锁定：过滤条件必须同时满足「过期 >24h」「身份反查失败」「凭据文件已有正式账号」，
任一条件不成立都要保留卡片，避免把有效会话或唯一登录方式一并吞掉。
"""
import os
import sys
import time
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import platforms.minimax as mm  # noqa: E402


def _rec(expired_hours=135.0):
    return {
        "access_token": "mmoat_" + "x" * 50 + "g8AQYQ",
        "refresh_token": "mmoat_rt_" + "y" * 40,
        "auth_mode": "bearer",
        "env": "prod", "region": "cn", "client_id": "mcode-public",
        "generation": 58,
        "expires_at_ms": int((time.time() - expired_hours * 3600) * 1000),
    }


class StaleSessionBase(unittest.TestCase):
    def setUp(self):
        self.rec = _rec()
        patches = [
            mock.patch.object(mm, "load_auth_store", return_value=[self.rec]),
            mock.patch.object(mm, "_cn_config_users", return_value=[]),
            mock.patch.object(mm, "load_token_cache", return_value=""),
            mock.patch.object(mm, "_local_jwt_identity", return_value=None),
            mock.patch.object(mm, "_real_uid_from_local", return_value=""),
        ]
        for p in patches:
            if p:
                p.start()
                self.addCleanup(p.stop)
        # 环境变量不应插进来干扰账号数
        env_p = mock.patch.dict(os.environ, {"MINIMAX_TOKEN": "", "MINIMAX_USER_ID": ""})
        env_p.start()
        self.addCleanup(env_p.stop)

    def _run(self, cred_items, store_info, expired_hours=135.0):
        self.rec["expires_at_ms"] = int((time.time() - expired_hours * 3600) * 1000)
        with mock.patch.object(mm, "_cred_file_items", return_value=cred_items), \
             mock.patch.object(mm, "_fetch_store_infos",
                               return_value=[(self.rec, store_info)]):
            return mm.load_accounts()


CRED = [("恬静", {"access_token": "mmoat_live_1", "user_id": "uid-1"}),
        ("一只总柴", {"access_token": "mmoat_live_2", "user_id": "uid-2"})]


class TestStaleSessionFilter(StaleSessionBase):
    def test_stale_unidentified_session_dropped_when_creds_exist(self):
        accs = self._run(CRED, None)
        self.assertEqual(set(accs), {"恬静", "一只总柴"})
        self.assertFalse(any(n.startswith("MiniMax·") for n in accs))

    def test_keeps_anonymous_card_when_no_cred_file(self):
        """唯一登录方式就是客户端时，宁可留一张错误卡，也不能让看板变空白。"""
        accs = self._run([], None)
        self.assertEqual(len(accs), 1)
        self.assertTrue(any(n.startswith("MiniMax·") for n in accs))

    def test_recently_expired_session_kept(self):
        """刚过期 1 小时的会话可能 RT 仍有效，交由 read_account 续期，不提前丢弃。"""
        accs = self._run(CRED, None, expired_hours=1.0)
        self.assertEqual(len(accs), 3)
        self.assertTrue(any(n.startswith("MiniMax·") for n in accs))

    def test_identified_session_kept_with_real_name(self):
        """身份反查成功 → 用真实备注名建卡（并可能与凭据文件归并），不得被跳过。"""
        info = {"name": "一只总柴", "sub_name": "一只总柴", "user_id": "uid-2",
                "real_user_id": "uid-2", "phone": ""}
        accs = self._run(CRED, info)
        self.assertFalse(any(n.startswith("MiniMax·") for n in accs))
        self.assertIn("恬静", accs)

    def test_filter_never_touches_real_accounts(self):
        accs = self._run(CRED, None)
        for nm, ent in accs.items():
            self.assertTrue(ent.get("access_token", "").startswith("mmoat_live_"))
            self.assertTrue(ent.get("user_id"))

    def test_warn_log_deduplicated_across_polls(self):
        """SWR 每 60s 重采一次，日志不得跟着每分钟刷一条。"""
        mm._STALE_WARNED.clear()
        with mock.patch("logstore.log") as m_log:
            self._run(CRED, None)
            self._run(CRED, None)
            self._run(CRED, None)
        self.assertEqual(m_log.call_count, 1)
        self.assertIn("g8AQYQ", m_log.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
