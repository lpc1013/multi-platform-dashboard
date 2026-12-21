# -*- coding: utf-8 -*-
"""千问办公「手机号 + 短信验证码」直登回归测试（2026-12-01 接入）

锁定以下不变量（全部来自真机实测，改动前先读 docstring）：
  1. 走 authorization_code + PKCE；设备码 grant 被上游关闭（400），不得回退到设备码
  2. 授权 URL 的 redirect_uri 必须是本地回环随机端口，state 必须校验
  3. access_token 是 HS256 JWT：身份取 sub/user_id，昵称取 username，
     不依赖额外接口（/user/info 只是补充脱敏手机号）
  4. 兑换失败的提示必须带上游 error_description，不能只说「失败」
  5. 落盘字段与本地导入同构，区别只在 refresh_kind=oauth
  6. 续期双链：kind 决定首选，另一条失败自动兜底；两条都 400 才判会话失效
"""
import base64
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)

import oauth_qwenwork as oq  # noqa: E402
import platforms.qwenwork as q  # noqa: E402


def _jwt(claims):
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return "%s.%s.%s" % (seg({"alg": "HS256", "typ": "JWT"}), seg(claims), "sig")


class TestPkceAndUrl(unittest.TestCase):
    def test_pkce_pair_is_rfc7636_safe(self):
        v, c = oq.pkce_pair()
        self.assertGreaterEqual(len(v), 43)
        self.assertLessEqual(len(v), 128)
        for ch in v:
            self.assertTrue(ch.isalnum() or ch in "-_", "verifier 只允许 base64url 字母表")
        import hashlib
        want = base64.urlsafe_b64encode(
            hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(c, want, "challenge 必须是 S256(verifier)")

    def test_pkce_changes_every_call(self):
        self.assertNotEqual(oq.pkce_pair()[0], oq.pkce_pair()[0])

    def test_authorize_url_carries_all_required_params(self):
        url = oq.build_authorize_url(51234, "CHAL", "ST1")
        self.assertTrue(url.startswith("https://qwenwork.cn/oauth2/auth?"))
        for frag in ("client_id=qwenwork-desktop-app", "response_type=code",
                     "redirect_uri=http%3A%2F%2F127.0.0.1%3A51234%2Foauth%2Fcallback",
                     "code_challenge=CHAL", "code_challenge_method=S256", "state=ST1"):
            self.assertIn(frag, url)
        self.assertIn("openid", url)
        self.assertIn("offline_access", url)


class TestTokenNormalization(unittest.TestCase):
    def test_claims_from_jwt(self):
        tok = _jwt({"sub": "uid-1", "user_id": "uid-1", "username": "一只总柴",
                    "email": "a@b.c", "exp": 1800000000})
        cl = oq.jwt_claims(tok)
        self.assertEqual(cl["user_id"], "uid-1")
        self.assertEqual(cl["username"], "一只总柴")
        self.assertEqual(oq.jwt_claims("not-a-jwt"), {})

    def test_normalize_standard_response(self):
        tok = _jwt({"sub": "uid-1", "username": "柴", "exp": 1800000000})
        g = oq.normalize_token({"access_token": tok, "refresh_token": "rt",
                                "expires_in": 3600, "token_type": "Bearer"})
        self.assertEqual(g["access_token"], tok)
        self.assertEqual(g["refresh_token"], "rt")
        self.assertEqual(g["user_id"], "uid-1")
        self.assertEqual(g["name"], "柴")
        self.assertEqual(g["refresh_kind"], "oauth")
        self.assertTrue(g["expires_at"].endswith("Z"))
        # exp 来自 JWT 时优先于 expires_in
        self.assertEqual(g["expires_at"],
                         time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(1800000000)))

    def test_normalize_rejects_missing_token(self):
        self.assertIsNone(oq.normalize_token({"refresh_token": "rt"}))
        self.assertIsNone(oq.normalize_token(None))

    def test_normalize_accepts_snake_and_camel_rt(self):
        tok = _jwt({"sub": "u"})
        self.assertEqual(oq.normalize_token({"access_token": tok, "refreshToken": "R"})["refresh_token"], "R")
        self.assertEqual(oq.normalize_token({"token": tok, "refresh_token": "R"})["access_token"], tok)


class TestExchangeCode(unittest.TestCase):
    def test_success_calls_token_endpoint_without_secret(self):
        tok = _jwt({"sub": "uid-9", "username": "柴", "exp": 1800000000})
        captured = {}

        class R:
            status_code = 200

            def json(self):
                return {"access_token": tok, "refresh_token": "rt-1", "expires_in": 3600}

        def fake_post(url, data=None, timeout=None, headers=None):
            captured["url"] = url
            captured["data"] = dict(data or {})
            return R()

        with mock.patch.object(oq.requests, "post", fake_post):
            ok, g = oq.exchange_code("CODE", "VER", "http://127.0.0.1:1/oauth/callback")
        self.assertTrue(ok, g)
        self.assertEqual(captured["url"], "https://qwenwork.cn/auth/oauth/token")
        d = captured["data"]
        self.assertEqual(d["grant_type"], "authorization_code")
        self.assertEqual(d["code"], "CODE")
        self.assertEqual(d["code_verifier"], "VER")
        self.assertEqual(d["client_id"], "qwenwork-desktop-app")
        self.assertNotIn("client_secret", d, "public client，绝不能带 client_secret")
        self.assertEqual(g["user_id"], "uid-9")

    def test_error_surfaces_upstream_description(self):
        class R:
            status_code = 400

            def json(self):
                return {"error": "invalid_grant",
                        "error_description": "authorization code expired"}

        with mock.patch.object(oq.requests, "post", lambda *a, **k: R()):
            ok, msg = oq.exchange_code("C", "V", "http://127.0.0.1:1/oauth/callback")
        self.assertFalse(ok)
        self.assertIn("400", msg)
        self.assertIn("authorization code expired", msg)

    def test_network_error_is_reported_not_raised(self):
        def boom(*a, **k):
            raise RuntimeError("connection reset")
        with mock.patch.object(oq.requests, "post", boom):
            ok, msg = oq.exchange_code("C", "V", "http://127.0.0.1:1/oauth/callback")
        self.assertFalse(ok)
        self.assertIn("网络", msg)


class TestSaveCredential(unittest.TestCase):
    def test_saved_record_matches_local_import_shape(self):
        import account_service as acs
        rec = {}

        def fake_save(platform, fields, name):
            rec["platform"] = platform
            rec["fields"] = dict(fields)
            rec["name"] = name
            return name or "x"

        tok = _jwt({"sub": "uid-7", "username": "一只总柴", "email": "e@x"})
        grant = {"access_token": tok, "refresh_token": "rt-9",
                 "expires_at": "2026-12-08T05:19:49Z", "user_id": "uid-7",
                 "name": "一只总柴", "email": "e@x", "phone": "186****8566",
                 "refresh_kind": "oauth"}
        with mock.patch.object(acs, "_save_cred", fake_save), \
                mock.patch.object(acs, "_invalidate_state", lambda *a, **k: None):
            ok, use, msg = acs._qwenwork_oauth_save("", grant)
        self.assertTrue(ok, msg)
        f = rec["fields"]
        self.assertEqual(rec["platform"], "qwenwork")
        for k in ("token", "refresh_token", "expires_at", "user_id", "email"):
            self.assertIn(k, f, "字段必须与本地导入同构：%s" % k)
        self.assertEqual(f["refresh_kind"], "oauth")
        self.assertEqual(f["user_id"], "uid-7")
        self.assertEqual(rec["name"], "一只总柴", "空备注名时用 JWT 昵称")
        self.assertIn("186", msg)

    def test_empty_token_rejected(self):
        import account_service as acs
        ok, use, msg = acs._qwenwork_oauth_save("x", {"access_token": ""})
        self.assertFalse(ok)
        self.assertIn("令牌", msg)


class TestRefreshDualChain(unittest.TestCase):
    def _run(self, kind, device_resp, oauth_resp):
        ent = {"token": "old", "refresh_token": "rt-old",
               "expires_at": "2000-01-01T00:00:00Z", "refresh_kind": kind}
        calls = []

        def fake_device(rt, timeout=25):
            calls.append("device")
            return device_resp

        def fake_oauth(rt, timeout=25):
            calls.append("oauth")
            return oauth_resp

        with mock.patch.object(q, "_refresh_post", fake_device), \
                mock.patch.object(q, "_oauth_refresh_post", fake_oauth), \
                mock.patch.object(q, "_persist", lambda n, e: (True, n)), \
                mock.patch.object(q, "load_accounts", lambda: {}):
            q._REFRESH_FAIL_UNTIL.pop("acct", None)
            ok, msg = q.try_refresh("acct", ent, force=True)
        return ok, msg, ent, calls

    def test_oauth_kind_prefers_oauth_endpoint(self):
        ok, msg, ent, calls = self._run(
            "oauth", (200, {}),
            (200, {"access_token": _jwt({"sub": "u"}), "refresh_token": "rt-new", "expires_in": 3600}))
        self.assertTrue(ok, msg)
        self.assertEqual(calls, ["oauth"], "kind=oauth 时不得先打 deviceToken")
        self.assertEqual(ent["token"], _jwt({"sub": "u"}))
        self.assertEqual(ent["refresh_kind"], "oauth")

    def test_oauth_kind_falls_back_to_device(self):
        ok, msg, ent, calls = self._run(
            "oauth", (200, {"device_token": "new", "refresh_token": "rt-d", "expires_in": 60}),
            (400, {"error": "invalid_grant"}))
        self.assertTrue(ok, msg)
        self.assertEqual(calls, ["oauth", "device"])
        self.assertEqual(ent["refresh_kind"], "device", "RT 换成 device 家族后必须改 kind")

    def test_device_kind_falls_back_to_oauth(self):
        ok, msg, ent, calls = self._run(
            "device", (400, {"error": "invalid_grant"}),
            (200, {"access_token": _jwt({"sub": "u"}), "refresh_token": "rt-o"}))
        self.assertTrue(ok, msg)
        self.assertEqual(calls, ["device", "oauth"])
        self.assertEqual(ent["refresh_kind"], "oauth")

    def test_both_chains_rejected_means_session_dead(self):
        ok, msg, ent, calls = self._run(
            "device", (401, {"error": "invalid_grant"}),
            (400, {"error": "invalid_grant"}))
        self.assertFalse(ok)
        self.assertIn("失效", msg)
        self.assertEqual(ent["token"], "old", "失败时不得污染内存凭据")
        self.assertEqual(calls, ["device", "oauth"])

    def test_server_error_does_not_switch_chain(self):
        ok, msg, ent, calls = self._run("device", (500, {"error": "boom"}), (200, {}))
        self.assertFalse(ok)
        self.assertEqual(calls, ["device"], "5xx 是上游故障，换链只会白打一次")
        self.assertIn("500", msg)


class TestStartJobValidation(unittest.TestCase):
    def test_rejects_non_11_digit(self):
        ok, msg, view = oq.start_qwenwork_sms_job("186", "n", lambda g: (True, "x", "m"))
        self.assertFalse(ok)
        self.assertIn("11 位", msg)
        self.assertIsNone(view)

    def test_rejects_masked_phone_with_actionable_hint(self):
        ok, msg, _ = oq.start_qwenwork_sms_job("186****8566", "n", lambda g: (True, "x", "m"))
        self.assertFalse(ok)
        self.assertIn("脱敏", msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
