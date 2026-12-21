# -*- coding: utf-8 -*-
"""豆包平台适配器单测（不发起任何真实网络请求）。

覆盖（2026-10-22 从豆包网页版 bundle 逆向的 API 契约；2026-11-25 起改为只读模式）：
  - 注册表 / cred_store 登记（PLATFORM_IDS / CRED_FILES / IDENT_FIELDS / DEFAULT_LABEL）
  - Cookie 工具：has_login（sessionid 判定）/ stable_uid（uid_tt、odin_tt）
  - ensure_identity 回填 + save_cred 身份语义（同身份换 cookie 沿用键名）
  - _resolve_code：手填活动码优先 > 启动配置自动获取 > 30 分钟缓存
  - read_account：无 Cookie / 登录过期(710012001) / 无活动 / 网络错误 /
    未签(chosen_type=1) / 已签(chosen_type=2) / 奖励文案解析
  - run_task（只读铁律）：未知任务 / 无 Cookie / 已签 ALREADY_TODAY /
    未签 → MANUAL_SIGN 手工签指引 / 绝不发 EP_LANDING_CHECKIN / 无浏览器代点
  - _parse_reward：「200 额度」「100 积分」「1.5 积分点」等
运行：python -m unittest tests.test_doubao   （用 pythoncore-3.14-64）
"""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]  # server/openai_proxy 导入链会把 argv[1] 当端口读
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)

import cred_store as cs            # noqa: E402
import platforms.doubao as dbt     # noqa: E402
import registry                    # noqa: E402

COOKIE = "sessionid=abc123; uid_tt=u_777; sessionid_ss=def456; odin_tt=o_1"


def _launch_ok(code="cg_2026"):
    return (200, {"code": 0, "data": {"ug_campaign_info": {"campaign_group_code": code}}})


def _landing(chosen, title="今日签到领 200 额度", content="PC 端签到活动"):
    key = "complete_page_info" if chosen == dbt.CH_DONE else "main_page_info"
    return (200, {"code": 0, "data": {
        "chosen_type": chosen,
        key: {"title": title, "content": content, "buttons": [{"title": "立即签到"}]}}})


def _fake_req(routes, default=(200, {"code": 0, "data": {}})):
    """按 path 路由的 _req 替身：routes: {path: (status, json)}
    返回带 call_count / call_args_list 的 Mock。"""
    def _req(ent, path, body=None, timeout=25):
        return routes.get(path, default)
    return mock.Mock(side_effect=_req)


class TestRegistration(unittest.TestCase):
    def test_registry(self):
        self.assertIn("doubao", registry.PLATFORM_IDS)
        mod = registry.modules()["doubao"] if hasattr(registry, "modules") else None
        if mod is not None:
            self.assertEqual(mod.LABEL, "豆包")
            self.assertEqual([t["key"] for t in mod.TASKS], ["checkin"])

    def test_cred_store_entries(self):
        self.assertIn("doubao", cs.CRED_FILES)
        self.assertEqual(cs.IDENT_FIELDS["doubao"][0], "user_id")
        self.assertEqual(cs.DEFAULT_LABEL["doubao"], "豆包")
        self.assertTrue(cs.CRED_FILES["doubao"].endswith("doubao_accounts.json"))


class TestCookieIdentity(unittest.TestCase):
    def test_has_login(self):
        self.assertTrue(dbt.has_login("sessionid=abc"))
        self.assertTrue(dbt.has_login("a=1; sessionid_ss=xyz"))
        self.assertTrue(dbt.has_login("a=1;SESSIONID=xyz"))
        self.assertFalse(dbt.has_login("a=1; b=2"))
        self.assertFalse(dbt.has_login(""))

    def test_stable_uid(self):
        self.assertEqual(dbt.stable_uid(COOKIE), "u_777")
        self.assertEqual(dbt.stable_uid("odin_tt=o_9; x=1"), "o_9")
        self.assertEqual(dbt.stable_uid("uid_tt_ss=u_ss1"), "u_ss1")
        self.assertEqual(dbt.stable_uid("sessionid=abc"), "")

    def test_cred_store_stable_uid_alias(self):
        self.assertEqual(cs.doubao_stable_uid(COOKIE), dbt.stable_uid(COOKIE))

    def test_ensure_identity_backfill(self):
        rec = {"cookie": COOKIE}
        cs.ensure_identity("doubao", rec)
        self.assertEqual(rec.get("user_id"), "u_777")

    def test_ensure_identity_keeps_existing_user_id(self):
        rec = {"cookie": COOKIE, "user_id": "manual"}
        cs.ensure_identity("doubao", rec)
        self.assertEqual(rec["user_id"], "manual")

    def test_ensure_identity_no_uid_no_backfill(self):
        rec = {"cookie": "sessionid=abc"}
        cs.ensure_identity("doubao", rec)
        self.assertNotIn("user_id", rec)


class TestSaveCredIdentity(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="doubao_")
        self.path = os.path.join(self.dir, "doubao_accounts.json")
        self.cf = {"doubao": self.path}

    def _save(self, uid, ideal):
        rec = {"cookie": "sessionid=s1; uid_tt=%s" % uid}
        cs.ensure_identity("doubao", rec)
        return cs.save_cred("doubao", rec, ideal, cred_files=self.cf)

    def _read(self):
        with open(self.path, encoding="utf-8") as f:
            return json.load(f)

    def test_same_identity_reuses_key_after_cookie_rotation(self):
        k1 = self._save("u_same", "豆包·主号")
        k2 = self._save("u_same", "豆包·换个名")
        self.assertEqual(k1, k2)
        self.assertEqual(len(self._read()), 1)

    def test_different_identity_new_card(self):
        k1 = self._save("u_a", "豆包·主号")
        k2 = self._save("u_b", "豆包·主号")
        self.assertNotEqual(k1, k2)
        self.assertEqual(len(self._read()), 2)


class TestResolveCode(unittest.TestCase):
    def setUp(self):
        dbt._code_cache.clear()

    def tearDown(self):
        dbt._code_cache.clear()

    def test_manual_code_first(self):
        ent = {"cookie": COOKIE, "campaign_group_code": "manual_cg"}
        with mock.patch.object(dbt, "_req") as m:
            code, err = dbt._resolve_code(ent)
        self.assertEqual((code, err), ("manual_cg", ""))
        m.assert_not_called()          # 手填码不打网络

    def test_auto_from_launch(self):
        with mock.patch.object(dbt, "_req", _fake_req({dbt.EP_LAUNCH: _launch_ok("cg_x")})):
            code, err = dbt._resolve_code({"cookie": COOKIE})
        self.assertEqual((code, err), ("cg_x", ""))

    def test_cache_hit_skips_launch(self):
        routes = {dbt.EP_LAUNCH: _launch_ok("cg_cached")}
        with mock.patch.object(dbt, "_req", _fake_req(routes)) as m:
            c1, _ = dbt._resolve_code({"cookie": COOKIE})
            c2, _ = dbt._resolve_code({"cookie": COOKIE})
        self.assertEqual(c1, "cg_cached")
        self.assertEqual(c2, "cg_cached")
        self.assertEqual(m.call_count, 1)   # 第二次走缓存

    def test_launch_login_expired(self):
        routes = {dbt.EP_LAUNCH: (200, {"code": dbt.ERR_LOGIN, "msg": "登录已过期，请重新登录"})}
        with mock.patch.object(dbt, "_req", _fake_req(routes)):
            code, err = dbt._resolve_code({"cookie": COOKIE})
        self.assertEqual((code, err), ("", "login"))

    def test_launch_no_campaign(self):
        routes = {dbt.EP_LAUNCH: (200, {"code": 0, "data": None})}
        with mock.patch.object(dbt, "_req", _fake_req(routes)):
            code, err = dbt._resolve_code({"cookie": COOKIE})
        self.assertEqual((code, err), ("", "nocampaign"))

    def test_launch_network_error(self):
        routes = {dbt.EP_LAUNCH: (-1, "timed out")}
        with mock.patch.object(dbt, "_req", _fake_req(routes)):
            code, err = dbt._resolve_code({"cookie": COOKIE})
        self.assertEqual((code, err), ("", "net"))

    def test_dig_campaign_code_fallbacks(self):
        self.assertEqual(dbt._dig_campaign_code({"campaign_group_code": "c1"}), "c1")
        self.assertEqual(dbt._dig_campaign_code({"ugCampaignInfo": {"campaignGroupCode": "c2"}}), "c2")
        self.assertEqual(dbt._dig_campaign_code({"ug_campaign_info": {"campaignGroupCode": "c3"}}), "c3")
        self.assertEqual(dbt._dig_campaign_code({}), "")
        self.assertEqual(dbt._dig_campaign_code(None), "")


class TestParseDaily(unittest.TestCase):
    """v3/detail 每日签到任务解析（兼容 daily_checkin 与 task_status 两种判据）。"""

    def test_checked_in_today_true(self):
        data = {"tasks": [{"campaign_code": "other", "task_status": 0},
                          {"campaign_code": "daily_signin",
                           "daily_checkin": {"checked_in_today": True, "continuous_days": 3,
                                             "total_days": 7, "last_checkin_date": "2026-12-01",
                                             "reward": {"reward_amount": 200}}}]}
        d = dbt._parse_daily(data)
        self.assertTrue(d["checked"])
        self.assertEqual(d["reward"], 200)
        self.assertEqual(d["streak"], 3)
        self.assertEqual(d["total_days"], 7)
        self.assertEqual(d["last_date"], "2026-12-01")

    def test_task_status_3_means_checked(self):
        data = {"milestones": [{"task_kind": "daily_signin", "task_status": 3}]}
        self.assertTrue(dbt._parse_daily(data)["checked"])

    def test_task_status_1_not_checked(self):
        data = {"tasks": [{"campaign_code": "daily_signin", "task_status": 1,
                           "daily_checkin": {"checked_in_today": False,
                                             "reward": {"reward_amount": 200}}}]}
        d = dbt._parse_daily(data)
        self.assertFalse(d["checked"])
        self.assertEqual(d["reward"], 200)

    def test_inconsistent_prefers_checked(self):
        """task_status=3 但 checked_in_today=false → 以「已签」为准（宁可少提交）。"""
        data = {"tasks": [{"campaign_code": "daily_signin", "task_status": 3,
                           "daily_checkin": {"checked_in_today": False}}]}
        self.assertTrue(dbt._parse_daily(data)["checked"])

    def test_no_daily_task_returns_none(self):
        self.assertIsNone(dbt._parse_daily({"tasks": [{"task_status": 0}]}))
        self.assertIsNone(dbt._parse_daily({}))
        self.assertIsNone(dbt._parse_daily(None))


class TestReadState(unittest.TestCase):
    """状态机：v3/detail 为主，明确区分「活动不可用」与「凭据异常」。"""

    def setUp(self):
        dbt._code_cache.clear()

    def tearDown(self):
        dbt._code_cache.clear()
        mock.patch.stopall()

    def test_detail_ok_not_signed(self):
        data = {"tasks": [{"campaign_code": "daily_signin", "task_status": 1,
                           "daily_checkin": {"checked_in_today": False,
                                             "reward": {"reward_amount": 200},
                                             "continuous_days": 0}}]}
        with mock.patch.object(dbt, "_detail", return_value=(data, "", "")):
            st = dbt._read_state({"cookie": COOKIE})
        self.assertEqual(st["state"], "ok")
        self.assertFalse(st["signed"])
        self.assertEqual(st["reward"], 200)

    def test_detail_campaign_not_found_is_unavailable(self):
        with mock.patch.object(dbt, "_detail",
                               return_value=(None, "unavailable", "活动暂不可用")), \
             mock.patch.object(dbt, "_campaign_hit", return_value=True):
            st = dbt._read_state({"cookie": COOKIE})
        self.assertEqual(st["state"], "unavailable")
        self.assertFalse(st["signed"])
        self.assertIn("暂不可用", st["msg"])
        self.assertTrue(st["hit_v3"])

    def test_detail_unavailable_but_account_not_hit(self):
        with mock.patch.object(dbt, "_detail",
                               return_value=(None, "unavailable", "x")), \
             mock.patch.object(dbt, "_campaign_hit", return_value=False):
            st = dbt._read_state({"cookie": COOKIE})
        self.assertEqual(st["state"], "unavailable")
        self.assertIn("未命中", st["msg"])

    def test_detail_login_maps_login(self):
        with mock.patch.object(dbt, "_detail",
                               return_value=(None, "login", "登录已过期")):
            st = dbt._read_state({"cookie": COOKIE})
        self.assertEqual(st["state"], "login")

    def test_detail_net_falls_back_to_landing(self):
        routes = {dbt.EP_LAUNCH: _launch_ok(),
                  dbt.EP_LANDING_GET: _landing(dbt.CH_MAIN, "今日签到领 200 额度")}
        with mock.patch.object(dbt, "_detail", return_value=(None, "net", "HTTP -1")), \
             mock.patch.object(dbt, "_req", _fake_req(routes)):
            st = dbt._read_state({"cookie": COOKIE})
        self.assertEqual(st["state"], "ok")
        self.assertFalse(st["signed"])
        self.assertEqual(st["reward"], 200)

    def test_detail_net_fallback_also_fails_is_error(self):
        routes = {dbt.EP_LAUNCH: (-1, "conn"), dbt.EP_LANDING_GET: (-1, "conn")}
        with mock.patch.object(dbt, "_detail", return_value=(None, "net", "HTTP -1")), \
             mock.patch.object(dbt, "_req", _fake_req(routes)):
            st = dbt._read_state({"cookie": COOKIE})
        self.assertEqual(st["state"], "error")


class TestReadAccount(unittest.TestCase):
    """read_account 只做字段映射：凭据有效时 ok=True（不误标「凭据异常」）。"""

    def test_no_cookie(self):
        r = dbt.read_account("t", {})
        self.assertFalse(r["ok"])
        self.assertIn("Cookie", r["error"])

    def test_login_state_marks_error(self):
        with mock.patch.object(dbt, "_read_state",
                               return_value={"state": "login", "signed": False,
                                             "msg": "Cookie 已失效"}):
            r = dbt.read_account("t", {"cookie": COOKIE})
        self.assertFalse(r["ok"])
        self.assertIn("失效", r["error"])

    def test_unavailable_keeps_ok_true(self):
        """活动停摆 → ok=True（否则前端误标「凭据异常」）+ campaign_state 标记。"""
        with mock.patch.object(dbt, "_read_state",
                               return_value={"state": "unavailable", "signed": False,
                                             "msg": "活动暂不可用（上游切换/维护中，稍后自动恢复）",
                                             "hit_v3": True}):
            r = dbt.read_account("t", {"cookie": COOKIE})
        self.assertTrue(r["ok"])
        self.assertIsNone(r["error"])
        self.assertEqual(r["extra"]["campaign_state"], "unavailable")
        self.assertFalse(r["extra"]["can_sign_in"])
        self.assertIn("暂不可用", r["extra"]["campaign_note"])

    def test_ok_not_signed(self):
        with mock.patch.object(dbt, "_read_state",
                               return_value={"state": "ok", "signed": False, "reward": 200,
                                             "streak": 0, "last_date": "2026-11-20"}):
            r = dbt.read_account("t", {"cookie": COOKIE})
        self.assertTrue(r["ok"])
        self.assertFalse(r["signed_today"])
        self.assertTrue(r["extra"]["can_sign_in"])
        self.assertEqual(r["extra"]["today_reward"], 200)
        self.assertEqual(r["extra"]["last_checkin_date"], "2026-11-20")
        self.assertEqual(r["credits"]["remain"], 0)   # 无余额接口，不编造

    def test_ok_signed(self):
        with mock.patch.object(dbt, "_read_state",
                               return_value={"state": "ok", "signed": True, "reward": 200,
                                             "streak": 5}):
            r = dbt.read_account("t", {"cookie": COOKIE})
        self.assertTrue(r["ok"])
        self.assertTrue(r["signed_today"])
        self.assertFalse(r["extra"]["can_sign_in"])
        self.assertEqual(r["extra"]["streak_days"], 5)

    def test_error_state(self):
        with mock.patch.object(dbt, "_read_state",
                               return_value={"state": "error", "signed": False,
                                             "msg": "签到状态查询失败（HTTP -1）"}):
            r = dbt.read_account("t", {"cookie": COOKIE})
        self.assertFalse(r["ok"])
        self.assertIn("查询失败", r["error"])


class TestDeviceIds(unittest.TestCase):
    """设备指纹派生（2026-12-01 真机实测的关键：19 位数字形态才被上游接受）。"""

    def test_deterministic_and_19_digits(self):
        c = "sessionid=abc123; uid_tt=u1"
        a = dbt._device_ids(c)
        b = dbt._device_ids(c)
        self.assertEqual(a, b)                     # 同账号跨调用稳定
        self.assertEqual(len(set(a)), 3)           # dev/web/tea 三值互异
        for v in a:
            self.assertEqual(len(v), 19)
            self.assertTrue(v.isdigit())

    def test_different_accounts_differ(self):
        self.assertNotEqual(dbt._device_ids("sessionid=a")[0],
                            dbt._device_ids("sessionid=b")[0])

    def test_missing_session_falls_back(self):
        self.assertEqual(len(dbt._device_ids("")[0]), 19)

    def test_query_contains_device_fingerprint(self):
        q = dbt._query_v3("sessionid=abc")
        self.assertIn("device_id=", q)
        self.assertIn("web_id=", q)
        self.assertIn("tea_uuid=", q)
        self.assertIn("samantha_web=1", q)
        self.assertIn("pc_version=", q)
        # device_id 必须是 19 位数字（空值/16 位会被上游判 campaign not found）
        dev = q.split("device_id=")[1].split("&")[0]
        self.assertEqual(len(dev), 19)
        self.assertTrue(dev.isdigit())


class TestCheckinHttp(unittest.TestCase):
    def test_success_parses_reward_and_idempotent(self):
        resp = (200, {"code": 0, "data": {"checked_in": True, "idempotent": True,
                                          "reward_amount": 200, "continuous_days": 3}})
        with mock.patch.object(dbt, "_req", return_value=resp) as m:
            ok, msg, data = dbt.checkin_http({"cookie": COOKIE})
        self.assertTrue(ok)
        self.assertEqual(data["reward_amount"], 200)
        self.assertTrue(data["idempotent"])
        path = m.call_args.args[1]
        self.assertTrue(path.startswith(dbt.EP_LANDING_CHECKIN + "?"))
        self.assertEqual(m.call_args.args[2], {"scene": dbt.V3_GROUP})

    def test_upstream_710010702_not_retried(self):
        with mock.patch.object(dbt, "_req", return_value=(200, {"code": 710010702, "msg": "系统错误"})) as m:
            ok, msg, data = dbt.checkin_http({"cookie": COOKIE})
        self.assertFalse(ok)
        self.assertIn("不重试", msg)
        self.assertEqual(m.call_count, 1)          # 单次，绝无重试

    def test_network_error(self):
        with mock.patch.object(dbt, "_req", return_value=(-1, "conn")):
            ok, msg, _ = dbt.checkin_http({"cookie": COOKIE})
        self.assertFalse(ok)
        self.assertIn("HTTP", msg)

    def test_checked_in_false_is_failure(self):
        with mock.patch.object(dbt, "_req",
                               return_value=(200, {"code": 0, "data": {"checked_in": False}})):
            ok, msg, _ = dbt.checkin_http({"cookie": COOKIE})
        self.assertFalse(ok)


class TestRunTask(unittest.TestCase):
    """2026-12-01 定稿：v3/detail 状态 + HTTP 直签（派生设备指纹）。
    - 单次提交、失败绝不重试
    - 成功以回读 detail 翻转 checked_in_today 为准
    - 活动不可用/无任务时不提交"""

    def setUp(self):
        dbt._code_cache.clear()
        self.ci = mock.patch.object(
            dbt, "checkin_http",
            return_value=(False, "上游拒绝（710010702 风控码），本次不重试", None)).start()
        self.rs = mock.patch.object(
            dbt, "_read_state",
            return_value={"state": "ok", "signed": False, "reward": 200,
                          "streak": 0}).start()

    def tearDown(self):
        dbt._code_cache.clear()
        mock.patch.stopall()

    def test_browser_fallback_removed(self):
        """锁死：适配器不得再持有 playwright 注入 Cookie 代点入口。"""
        self.assertFalse(hasattr(dbt, "browser_checkin"),
                         "browser_checkin 已移除，若恢复视为回退")
        self.assertFalse(hasattr(dbt, "_checkin_via_browser"))

    def test_unknown_task_key(self):
        r = dbt.run_task("t", {"cookie": COOKIE}, "badkey")
        self.assertFalse(r["ok"])
        self.assertEqual(r["msg"], "未知任务")

    def test_no_cookie(self):
        r = dbt.run_task("t", {}, "checkin")
        self.assertFalse(r["ok"])

    def test_already_signed(self):
        self.rs.return_value = {"state": "ok", "signed": True, "reward": 200, "streak": 5}
        r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertTrue(r["ok"])
        self.assertEqual(r["flag"], "ALREADY_TODAY")
        self.assertIn("连签 5 天", r["msg"])
        self.ci.assert_not_called()                # 已签绝不重复提交

    def test_unavailable_no_submit(self):
        self.rs.return_value = {"state": "unavailable", "signed": False,
                                "msg": "活动暂不可用（上游切换/维护中，稍后自动恢复）"}
        r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertFalse(r["ok"])
        self.assertEqual(r["flag"], "UNAVAILABLE")
        self.ci.assert_not_called()

    def test_login_and_error_report_directly(self):
        for st, expect in (({"state": "login", "signed": False, "msg": "登录已过期"},
                            "重新登录"),
                           ({"state": "error", "signed": False, "msg": "查询失败"},
                            "查询失败")):
            self.rs.return_value = st
            r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
            self.assertFalse(r["ok"])
            self.assertIn(expect, r["msg"])
            self.ci.assert_not_called()

    def test_unsigned_default_manual_no_submit(self):
        """未签默认不代签（领取被限死在客户端上下文）：不发写请求、给出准确指引。"""
        r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertFalse(r["ok"])
        self.assertEqual(r["flag"], "MANUAL_SIGN")
        self.assertIn("每日签到", r["msg"])
        self.assertIn("200 额度", r["msg"])
        self.ci.assert_not_called()                # 默认零写请求

    def test_unsigned_env_flag_tries_once(self):
        """显式实验开关下只提交一次，失败即转手工（绝不重试）。"""
        with mock.patch.dict("os.environ", {"DOUBAO_TRY_HTTP_CHECKIN": "1"}):
            r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertFalse(r["ok"])
        self.assertEqual(r["flag"], "MANUAL_SIGN")
        self.ci.assert_called_once()

    def test_checkin_success_confirmed_by_detail_flip(self):
        """HTTP 成功 + 回读 detail 翻转为已签 → SUCCESS + 奖励/连签。"""
        seq = [{"state": "ok", "signed": False, "reward": 200},
               {"state": "ok", "signed": True, "reward": 200, "streak": 1}]
        self.rs.side_effect = seq
        with mock.patch.object(dbt, "checkin_http",
                               return_value=(True, "", {"checked_in": True, "idempotent": True,
                                                        "reward_amount": 200,
                                                        "continuous_days": 1})), \
             mock.patch.dict("os.environ", {"DOUBAO_TRY_HTTP_CHECKIN": "1"}):
            r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertTrue(r["ok"])
        self.assertEqual(r["flag"], "SUCCESS")
        self.assertEqual(r["gain"], 200)
        self.assertIn("连签 1 天", r["msg"])
        self.assertEqual(self.rs.call_count, 2)

    def test_checkin_success_but_detail_unconfirmed(self):
        with mock.patch.object(dbt, "checkin_http",
                               return_value=(True, "", {"checked_in": True, "reward_amount": 200})), \
             mock.patch.dict("os.environ", {"DOUBAO_TRY_HTTP_CHECKIN": "1"}):
            r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertTrue(r["ok"])
        self.assertEqual(r["flag"], "SUCCESS")
        self.assertIn("稍后刷新", r["msg"])

    def test_unsigned_no_reward_no_fabrication(self):
        self.rs.return_value = {"state": "ok", "signed": False}
        r = dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertFalse(r["ok"])
        self.assertIn("每日签到", r["msg"])
        self.assertNotIn("额度", r["msg"].split("每日签到")[1].split("（看板")[0])

    def test_no_write_request_by_default(self):
        """默认零上游请求：状态走 _read_state（已 mock），不碰 _req、不调 checkin。"""
        m = _fake_req({})
        with mock.patch.object(dbt, "_req", m):
            dbt.run_task("t", {"cookie": COOKIE}, "checkin")
        self.assertEqual(m.call_args_list, [])
        self.ci.assert_not_called()


class TestParseReward(unittest.TestCase):
    def test_variants(self):
        self.assertEqual(dbt._parse_reward("今日签到领 200 额度"), 200)
        self.assertEqual(dbt._parse_reward("签到得 100 积分"), 100)
        self.assertEqual(dbt._parse_reward("奖励 1.5 积分点"), 1.5)
        self.assertEqual(dbt._parse_reward("领50个豆"), 50)
        self.assertIsNone(dbt._parse_reward("今日签到"))
        self.assertIsNone(dbt._parse_reward(""))
        self.assertIsNone(dbt._parse_reward(None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
