# -*- coding: utf-8 -*-
"""browser_login 模块单测（不依赖 playwright，仅覆盖纯逻辑）。

覆盖：
  - _BROWSER_LOGIN_CFG 含 doubao 条目且字段契约正确（capture=full / login_cookie / domains）
  - _build_cookie_string：按域过滤 + 去重保序 + 空值跳过
  - browser_login 对未知平台 / 未配置平台的拒绝分支（不弹浏览器）
运行：python -m unittest tests.test_browser_login
"""
import os
import sys
import unittest

sys.argv = [sys.argv[0]]  # 阻断 server/openai_proxy 导入链把 argv[1] 当端口读
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import browser_login as bl   # noqa: E402


class TestCfg(unittest.TestCase):
    def test_doubao_present(self):
        self.assertIn("doubao", bl._BROWSER_LOGIN_CFG)
        cfg = bl._BROWSER_LOGIN_CFG["doubao"]
        self.assertEqual(cfg.get("capture"), "full")
        self.assertEqual(cfg.get("login_cookie"), "sessionid")
        self.assertIn(".doubao.com", cfg.get("domains", []))
        self.assertTrue(cfg.get("deadline", 0) >= 180)
        self.assertIn("chat", cfg.get("url", ""))

    def test_lingxi_unchanged(self):
        cfg = bl._BROWSER_LOGIN_CFG["lingxi"]
        self.assertEqual(cfg.get("capture"), "single")
        self.assertEqual(cfg.get("cookie_name"), "wps_sid")


class TestBuildCookieString(unittest.TestCase):
    def _cookies(self):
        return [
            {"name": "sessionid", "value": "abc", "domain": ".doubao.com"},
            {"name": "uid_tt", "value": "u1", "domain": "www.doubao.com"},
            {"name": "sid_other", "value": "x", "domain": ".example.com"},  # 应被过滤
            {"name": "sessionid_ss", "value": "def", "domain": ".doubao.com"},
            {"name": "empty_val", "value": "", "domain": ".doubao.com"},     # 空值跳过
            {"name": "sessionid", "value": "abc", "domain": ".doubao.com"},  # 重复去重
        ]

    def test_filters_and_dedup(self):
        s = bl._build_cookie_string(self._cookies(), [".doubao.com", "doubao.com", "www.doubao.com"])
        self.assertIn("sessionid=abc", s)
        self.assertIn("uid_tt=u1", s)
        self.assertIn("sessionid_ss=def", s)
        self.assertNotIn("sid_other", s)
        self.assertNotIn("empty_val", s)
        self.assertEqual(s.count("sessionid=abc"), 1)   # 去重

    def test_empty_domains_returns_empty(self):
        s = bl._build_cookie_string(self._cookies(), [])
        self.assertEqual(s, "")

    def test_no_matching_cookies(self):
        s = bl._build_cookie_string([{"name": "a", "value": "1", "domain": ".x.com"}],
                                     [".doubao.com"])
        self.assertEqual(s, "")


class TestBrowserLoginReject(unittest.TestCase):
    def test_unknown_platform(self):
        ok, msg, cred = bl.browser_login("nope", lambda s, t: None)
        self.assertFalse(ok)
        self.assertIsNone(cred)
        self.assertIn("不支持", msg)

    def test_doubao_config_reachable(self):
        # 仅校验配置可达，不真正拉浏览器（progress 回调空实现）
        self.assertIsNotNone(bl._BROWSER_LOGIN_CFG.get("doubao"))


class TestCheckinCfg(unittest.TestCase):
    def test_doubao_checkin_cfg(self):
        self.assertIn("doubao", bl._BROWSER_CHECKIN_CFG)
        cfg = bl._BROWSER_CHECKIN_CFG["doubao"]
        self.assertIn("pc/agent-explore", cfg.get("url", ""))
        self.assertTrue(cfg.get("success_texts"))
        self.assertIn("签到成功", cfg["success_texts"])
        self.assertIn("200 额度", cfg["success_texts"])
        self.assertTrue(cfg.get("click_texts"))
        self.assertIn(".doubao.com", cfg.get("domains", []))


class TestCheckinPureHelpers(unittest.TestCase):
    def test_parse_cookie_pairs(self):
        pairs = bl._parse_cookie_pairs("a=b; c=d;  e=f ; g")
        self.assertEqual(pairs, [("a", "b"), ("c", "d"), ("e", "f")])  # g 无 = 跳过
        self.assertEqual(bl._parse_cookie_pairs(""), [])
        self.assertEqual(bl._parse_cookie_pairs(None), [])

    def test_build_checkin_cookies(self):
        pairs = [("sessionid", "abc"), ("uid_tt", "u1")]
        ck = bl._build_checkin_cookies(pairs, [".doubao.com", "www.doubao.com"])
        # 每个键值对每个域一份
        self.assertEqual(len(ck), 4)
        for c in ck:
            self.assertEqual(c["path"], "/")
            self.assertIn(c["domain"], [".doubao.com", "www.doubao.com"])
        # 空 name 跳过
        self.assertEqual(bl._build_checkin_cookies([("", "x")], [".doubao.com"]), [])

    def test_contains_any(self):
        self.assertTrue(bl._contains_any("签到成功，获得 200 额度", ["签到成功", "已签到"]))
        self.assertTrue(bl._contains_any("今日已签", ["200 额度", "今日已签"]))
        self.assertFalse(bl._contains_any("活动已结束", ["签到成功", "200 额度"]))
        self.assertFalse(bl._contains_any("", ["签到成功"]))
        self.assertFalse(bl._contains_any(None, ["签到成功"]))


class TestCheckinReject(unittest.TestCase):
    def test_no_cookie(self):
        ok, msg, _ = bl.browser_checkin("doubao", "")
        self.assertFalse(ok)
        self.assertIn("未配置 Cookie", msg)

    def test_unknown_platform(self):
        ok, msg, _ = bl.browser_checkin("nope", "a=b")
        self.assertFalse(ok)
        self.assertIn("不支持", msg)


class TestManualBrowserClaim(unittest.TestCase):
    """2026-12-21：小浣熊「手动签到」——注入 cookie 打开领取页，交给用户自己拖滑块。"""

    def test_raccoon_cfg_present(self):
        cfg = bl._MANUAL_CLAIM_CFG["raccoon"]
        self.assertIn("xiaohuanxiong.com", cfg["url"])
        self.assertIn(".xiaohuanxiong.com", cfg["domains"])
        # 手动领取页要给足用户操作时间，不能秒关
        self.assertGreaterEqual(cfg.get("deadline") or 0, 300)

    def test_no_tokens_rejects(self):
        ok, msg, url = bl.manual_browser_claim("raccoon", {})
        self.assertFalse(ok)
        self.assertIn("未配置", msg)
        self.assertIsNone(url)

    def test_unknown_platform_rejects(self):
        ok, msg, url = bl.manual_browser_claim("nope", {"a": "b"})
        self.assertFalse(ok)
        self.assertIn("不支持", msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestSliderAutomation(unittest.TestCase):
    """2026-12-21：小浣熊一键签到——拟人轨迹 + 滑块几何（纯函数，不依赖 playwright）。"""

    def test_human_track_sum_exact(self):
        import random
        for d in (258, 120, 47, 3):
            tr = bl.human_track(d, rng=random.Random(7))
            self.assertGreater(len(tr), 40)
            self.assertAlmostEqual(sum(x for x, _ in tr), d, places=6)
            # y 抖动受控（±3px 内）
            self.assertTrue(all(abs(y) <= 3.0 for _, y in tr))

    def test_human_track_zero(self):
        self.assertEqual(bl.human_track(0), [])
        self.assertEqual(bl.human_track(-5), [])

    def test_human_track_not_uniform(self):
        """拟人：不是匀速直线——前半段/后半段步长应不同，且 y 有变化。"""
        import random
        tr = bl.human_track(258, rng=random.Random(1))
        xs = [x for x, _ in tr]
        first, last = xs[:10], xs[-10:]
        self.assertNotAlmostEqual(sum(first) / 10, sum(last) / 10, places=3)
        self.assertTrue(any(abs(y) > 0.2 for _, y in tr))

    def test_slider_drag_distance_nc(self):
        # 标准阿里云 nc：轨道 300×42、把手 42 左对齐 → 258（不可写死 300）
        h = {"x": 100, "y": 50, "w": 42, "h": 42}
        t = {"x": 100, "y": 50, "w": 300, "h": 42}
        self.assertEqual(bl.slider_drag_distance(h, t), 258.0)

    def test_slider_drag_distance_clamped(self):
        # 把手已贴右壁 → 0（不出现负数）
        h = {"x": 358, "y": 50, "w": 42, "h": 42}
        t = {"x": 100, "y": 50, "w": 300, "h": 42}
        self.assertEqual(bl.slider_drag_distance(h, t), 0.0)

    def test_claim_texts_and_selectors_present(self):
        # 入口文案与滑块选择器是社区实测/站点常见选择器，被误删会静默失效
        for t in ("领取积分", "今日积分待领取"):
            self.assertIn(t, bl._CLAIM_CLICK_TEXTS)
        self.assertTrue(hasattr(bl, "_slider_dom_info"))

    def test_auto_claim_slider_signatures(self):
        import inspect
        sig = inspect.signature(bl.auto_claim_slider)
        for p in ("progress", "click_texts", "wait_slider", "max_clicks"):
            self.assertIn(p, sig.parameters)
        self.assertIn("auto_slider", inspect.signature(bl.manual_browser_claim).parameters)


class TestClaimJobApiContract(unittest.TestCase):
    """一键签到作业（tasks.CLAIM_JOBS）纯逻辑契约：与 BLOGINS 隔离、字段齐备。"""

    def test_new_claim_job_shape(self):
        import tasks
        jid = tasks._new_claim_job("raccoon", "测试号")
        self.assertTrue(jid.startswith("claim"))
        job = tasks.CLAIM_JOBS[jid]
        for k in ("platform", "name", "status", "text", "ok", "result", "finished", "started"):
            self.assertIn(k, job)
        self.assertFalse(job["finished"])
        # 与浏览器登录作业命名空间隔离（前端按 claim_status 轮询不会串台）
        self.assertNotIn(jid, tasks.BLOGINS)
        tasks.CLAIM_JOBS.pop(jid, None)

    def test_claim_progress_writes_status(self):
        import tasks
        jid = tasks._new_claim_job("raccoon", "x")
        tasks._claim_progress(jid, "slider", "拖滑块中")
        self.assertEqual(tasks.CLAIM_JOBS[jid]["status"], "slider")
        self.assertEqual(tasks.CLAIM_JOBS[jid]["text"], "拖滑块中")
        # 不存在的 jid 静默（不抛）
        tasks._claim_progress("nope", "a", "b")
        tasks.CLAIM_JOBS.pop(jid, None)


class TestAutoClaimClosesBrowser(unittest.TestCase):
    """2026-12-22：一键签到成功后必须自动关掉独占浏览器；失败才留给用户手动。"""

    def test_source_closes_on_success(self):
        import inspect
        src = inspect.getsource(bl.manual_browser_claim)
        # 成功分支：先 browser.close() 再 return True（含「已关闭」提示）
        self.assertIn("_auto_ok", src)
        self.assertIn("已自动关闭浏览器窗口", src)
        self.assertIn("浏览器已关闭", src)
        # 成功分支的 close 必须在保持窗口循环之前
        i_ok = src.find("if _auto_ok:")
        i_loop = src.find("deadline = time.time()")
        self.assertGreater(i_ok, 0)
        self.assertGreater(i_loop, i_ok)
        self.assertIn("browser.close()", src[i_ok:i_loop])

    def test_failure_keeps_window_open(self):
        import inspect
        src = inspect.getsource(bl.manual_browser_claim)
        # 未成功分支仍走「窗口保持到 deadline」的循环
        i_ok = src.find("if _auto_ok:")
        i_loop = src.find("deadline = time.time()")
        self.assertIn("while time.time() < deadline", src[i_loop:])


class TestUnifiedBrowserClaim(unittest.TestCase):
    """2026-12-22 用户定案：全看板「一键签到」只有一条通道（/api/run → browser_claim）。"""

    def test_claim_via_browser_entry(self):
        # 统一入口：一键签到 = auto_slider=True 的浏览器领取
        import inspect
        self.assertTrue(callable(bl.claim_via_browser))
        src = inspect.getsource(bl.claim_via_browser)
        self.assertIn("manual_browser_claim", src)
        self.assertIn("auto_slider=True", src)

    def test_raccoon_browser_claim_contract(self):
        # 适配器暴露 browser_claim(name, ent, progress) → (ok, msg)，且走统一入口
        import inspect
        from platforms import raccoon as rcn
        self.assertTrue(callable(rcn.browser_claim))
        sig = inspect.signature(rcn.browser_claim)
        self.assertEqual(list(sig.parameters)[:3], ["name", "ent", "progress"])
        src = inspect.getsource(rcn.browser_claim)
        self.assertIn("claim_via_browser", src)
        # 无登录态 → 结构化失败，不抛异常
        ok, msg = rcn.browser_claim("x", {"token": ""})
        self.assertFalse(ok)
        self.assertIn("登录态", msg)

    def test_raccoon_tokens_only_xhx(self):
        from platforms import raccoon as rcn
        self.assertEqual(rcn._browser_claim_tokens({"token": "T"}), {"xhx_token": "T"})
        self.assertIsNone(rcn._browser_claim_tokens({"token": ""}))

    def test_tasks_routes_to_browser_claim(self):
        # tasks.run_tasks 识别平台 browser_claim → 调它而不是 run_task
        import os
        import tasks
        from platforms import raccoon as rcn
        seen = []
        orig_claim, orig_accs = rcn.browser_claim, rcn.load_accounts
        rcn.browser_claim = lambda name, ent, progress=None: (seen.append(name), (True, "ok"))[1]
        rcn.load_accounts = lambda: {"测试号": {"token": "T"}}
        os.environ["DASHBOARD_SKIP_POST_REFRESH"] = "1"   # 别真去网络重读状态（纯逻辑测试）
        try:
            res = tasks.run_tasks("raccoon", ["测试号"], ("checkin",))
        finally:
            rcn.browser_claim, rcn.load_accounts = orig_claim, orig_accs
            os.environ.pop("DASHBOARD_SKIP_POST_REFRESH", None)
        self.assertTrue(res.get("ok"))
        self.assertEqual(seen, ["测试号"])
        st = res["results"][0]["steps"][0]
        self.assertTrue(st["ok"])
        self.assertEqual(st["msg"], "ok")

    def test_pinfo_marks_browser_claim(self):
        import tasks
        p = tasks._collect_pids(["raccoon"])
        self.assertTrue(p["raccoon"].get("browser_claim"))
        p2 = tasks._collect_pids(["lingxi"])
        self.assertFalse(p2["lingxi"].get("browser_claim"))

    def test_raccoon_has_single_checkin_path(self):
        # 小浣熊 TASKS 只有 checkin 一项（「应该只有一个签到接口」）
        from platforms import raccoon as rcn
        self.assertEqual([t["key"] for t in rcn.TASKS], ["checkin"])

    def test_old_open_claim_is_compat_alias(self):
        # 旧 /api/raccoon/open_claim 路由保留为兼容别名（委托统一通道），不再是独立实现
        import webapi
        fn = webapi._POST_ROUTES.get("/api/raccoon/open_claim")
        self.assertIsNotNone(fn)
        self.assertIn("_compat", fn.__name__)
        self.assertIn("/api/run", webapi._POST_ROUTES)

    def test_raccoon_already_signed_skips_browser(self):
        """2026-12-22：已签到的小浣熊不再弹浏览器窗口，只有未签到才弹。"""
        from platforms import raccoon as rcn
        orig_signed, orig_tok = rcn._already_signed_today, rcn._browser_claim_tokens
        calls = []
        rcn._already_signed_today = lambda ent: (True, "claimed")
        rcn._browser_claim_tokens = lambda ent, name="": {"xhx_token": "T"}
        try:
            ok, msg = rcn.browser_claim("测试号", {"token": "T"})
            self.assertTrue(ok)
            self.assertIn("已签到", msg)
            self.assertFalse(calls)   # 没进浏览器
        finally:
            rcn._already_signed_today, rcn._browser_claim_tokens = orig_signed, orig_tok

    def test_raccoon_already_signed_detection(self):
        """判据口径：daily_point_claim=claimed（当天）或今日 daily_grant 流水。"""
        from platforms import raccoon as rcn
        today = rcn._today_cst()
        # claimed + 当天 business_date_timestamp
        self.assertTrue(rcn._daily_claim_state({"daily_point_claim": {"status": "claimed"}})[0] == "claimed")
        # 构造 setting：claimed 但业务日期是昨天 → 不误判为今天已签
        import datetime as _dt
        yday = int((_dt.datetime.strptime(today, "%Y-%m-%d") - _dt.timedelta(days=1))
                   .replace(tzinfo=_dt.timezone.utc).timestamp()) * 1000
        s_old = {"daily_point_claim": {"status": "claimed", "business_date_timestamp": yday}}
        s_new = {"daily_point_claim": {"status": "claimed",
                                       "business_date_timestamp": int(_dt.datetime.strptime(today, "%Y-%m-%d").replace(tzinfo=_dt.timezone.utc).timestamp())*1000}}
        self.assertFalse(rcn._parse_ts_day(yday) == today)
        self.assertTrue(rcn._parse_ts_day(s_new["daily_point_claim"]["business_date_timestamp"]) == today)
        # 今日流水判据：daily_grant 当天 > 0 → 已签
        self.assertGreater(rcn._today_grant_points([
            {"biz_type": "daily_grant", "points": 300, "grant_at": today + "T08:00:00+08:00"}]), 0)
        self.assertEqual(rcn._today_grant_points([
            {"biz_type": "daily_grant", "points": 300, "grant_at": "2020-01-01T08:00:00+08:00"}]), 0)

    def test_raccoon_card_btn_disabled_when_signed(self):
        """前端：小浣熊已签到时「每日签到」按钮置灰，且 runOne 早退不弹浏览器。"""
        import io
        html = io.open("src/index.html", encoding="utf-8").read() if __import__("os").path.exists("src/index.html") \
            else io.open("index.html", encoding="utf-8").read()
        self.assertIn("doneBrowser", html)
        self.assertIn("今日已签到，无需重复签到", html)
        self.assertIn("acc.signed_today", html)


class TestWbaiLoginCleanProfile(unittest.TestCase):
    """2026-12-22：WB国际「网页登录」每次直接带出 lql 的修复契约。

    根因：_wbai_login 复用固定持久 profile，残留 GitHub/Keycloak cookie
    导致静默 SSO 自动登回上次账号。修复后每次登录必须用全新临时 profile，
    登录结束销毁，不留任何会话残留。
    """

    def test_login_uses_temp_profile_not_persistent(self):
        import inspect
        src = inspect.getsource(bl._wbai_login)
        self.assertIn("tempfile.mkdtemp", src)
        self.assertIn("wbai_login_", src)
        self.assertNotIn("_wbai_profile_dir()", src)
        # 成功/异常都要清理临时目录
        self.assertGreaterEqual(src.count("shutil.rmtree(profile_dir"), 2)

    def test_profile_not_shared_between_logins(self):
        # 两次 mkdtemp 必然不同路径（防「固定路径被复用」回归）
        import tempfile, shutil
        a = tempfile.mkdtemp(prefix="wbai_login_")
        b = tempfile.mkdtemp(prefix="wbai_login_")
        try:
            self.assertNotEqual(a, b)
        finally:
            shutil.rmtree(a, ignore_errors=True)
            shutil.rmtree(b, ignore_errors=True)

    def test_wipe_login_cookies_filters_domains(self):
        class _FakeCtx:
            def __init__(self):
                self.cleared_domains = []
                self._cookies = [
                    {"name": "user_session", "value": "x", "domain": ".github.com"},
                    {"name": "KEYCLOAK_SESSION", "value": "y", "domain": ".workbuddy.ai"},
                    {"name": "IDE", "value": "z", "domain": ".doubleclick.net"},
                    {"name": "keep_me", "value": "k", "domain": ".example.com"},
                ]
            def cookies(self):
                return list(self._cookies)
            def clear_cookies(self, domain=None):
                self.cleared_domains.append(domain)
                self._cookies = [c for c in self._cookies if c.get("domain") != domain]
        ctx = _FakeCtx()
        n = bl._wbai_wipe_login_cookies(ctx)
        self.assertEqual(n, 2)
        self.assertIn(".github.com", ctx.cleared_domains)
        self.assertIn(".workbuddy.ai", ctx.cleared_domains)
        left = [c["name"] for c in ctx._cookies]
        self.assertNotIn("user_session", left)
        self.assertNotIn("KEYCLOAK_SESSION", left)
        self.assertIn("IDE", left)
        self.assertIn("keep_me", left)
