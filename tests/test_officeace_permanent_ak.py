# -*- coding: utf-8 -*-
"""OfficeACE「永久访问密钥」模式（2026-10-27）。

背景：AgentArts 官方认证口径是「临时访问密钥才需要 X-Security-Token」，永久 AK/SK 不需要。
桌面客户端只给**当前登录号**续 STS，另一个号必然 2h 过期 → 每天要手机号重登。
改用 IAM 永久 AK/SK 后彻底摆脱这条链路，本文件锁定 5 条不变式：
  1. sts 为空时**不发** X-Security-Token（空值会被网关判成无效 token）；
  2. sts 非空时行为不变（临时凭证路径不回归）；
  3. _is_permanent 判定：只有 ak+sk 且无 sts；
  4. load_accounts 能读出永久条目，且**不被客户端临时会话覆盖**；
  5. 永久模式下 read_account 不排后台续期、不报「过期」。
运行：python -m unittest tests.test_officeace_permanent_ak   （无网络）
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

import platforms.officeace as po  # noqa: E402

URL = po.DEFAULT_HOST + po.SUB_PATH


class TestSignHeaders(unittest.TestCase):
    def test_permanent_omits_security_token(self):
        h = po.sign_request("GET", URL, "AKID", "SECRET", "")
        self.assertNotIn("X-Security-Token", h)
        self.assertIn("Authorization", h)

    def test_temporary_keeps_security_token(self):
        h = po.sign_request("GET", URL, "AKID", "SECRET", "STS-TOKEN")
        self.assertEqual(h.get("X-Security-Token"), "STS-TOKEN")

    def test_signature_differs_between_modes(self):
        a = po.sign_request("GET", URL, "AKID", "SECRET", "")["Authorization"]
        b = po.sign_request("GET", URL, "AKID", "SECRET", "STS")["Authorization"]
        self.assertNotEqual(a, b)


class TestPermanentMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "officeace_accounts.json")
        self._p = mock.patch.object(po, "_acc_paths", lambda _n: [self.path])
        self._p.start()

    def tearDown(self):
        self._p.stop()

    def _write(self, data):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(po.enc_cred(data), f)

    def test_is_permanent(self):
        self.assertTrue(po._is_permanent({"ak": "a", "sk": "s"}))
        self.assertTrue(po._is_permanent({"ak": "a", "sk": "s", "sts_token": ""}))
        self.assertFalse(po._is_permanent({"ak": "a", "sk": "s", "sts_token": "t"}))
        self.assertFalse(po._is_permanent({"ak": "a"}))

    def test_load_reads_permanent_entry(self):
        self._write({"perm": {"ak": "A1", "sk": "S1", "sts_token": "",
                              "host": po.DEFAULT_HOST, "region": po.REGION}})
        with mock.patch.object(po, "_load_tombs", lambda: set()), \
                mock.patch("local_import.read_officeace", return_value=(False, "", {})):
            accs = po.load_accounts()
        self.assertIn("perm", accs)
        self.assertTrue(po._is_permanent(accs["perm"]))

    def test_client_session_never_overrides_permanent(self):
        """客户端那条（带 sts + expires_at）不得盖掉永久条目。"""
        self._write({"perm": {"ak": "A1", "sk": "S1", "sts_token": "",
                              "host": po.DEFAULT_HOST, "region": po.REGION,
                              "user_id": "u1"}})
        live = {"perm": {"ak": "A2", "sk": "S2", "sts_token": "T2",
                         "expires_at": "2030-01-01T00:00:00.000Z",
                         "host": po.DEFAULT_HOST, "region": po.REGION,
                         "user_id": "u1"}}
        with mock.patch.object(po, "_load_tombs", lambda: set()), \
                mock.patch("local_import.read_officeace", return_value=(True, "", live)):
            accs = po.load_accounts()
        self.assertEqual(accs["perm"]["ak"], "A1")
        self.assertTrue(po._is_permanent(accs["perm"]))

    def test_read_account_permanent_no_renew_no_expired(self):
        ent = {"ak": "A1", "sk": "S1", "sts_token": "", "host": po.DEFAULT_HOST,
               "region": po.REGION, "phone": "13800000000"}
        with mock.patch.object(po, "_req", return_value=(200, {"subscription": {}})), \
                mock.patch.object(po, "_kick_bg_renew") as kick:
            res = po.read_account("perm", ent)
        kick.assert_not_called()
        self.assertTrue(res["extra"].get("permanent"))
        self.assertNotIn("过期", res.get("error") or "")

    def test_run_task_permanent_skips_quick_refresh(self):
        ent = {"ak": "A1", "sk": "S1", "sts_token": "", "host": po.DEFAULT_HOST,
               "region": po.REGION}
        with mock.patch.object(po, "_req", return_value=(200, {"bonus_skus": []})), \
                mock.patch.object(po, "try_refresh") as tr:
            res = po.run_task("perm", ent, "checkin")
        tr.assert_not_called()
        self.assertTrue(res["ok"])


if __name__ == "__main__":
    unittest.main()
