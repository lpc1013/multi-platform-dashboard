# -*- coding: utf-8 -*-
"""DS-Flash 统一池「免费优先、先到期先用」调度语义测试（2026-12-21 用户定案）。

用户策略原话：
  「优先用免费的，然后是最近要到期的，比方说它是每日送的积分，就优先用这个。
   然后其次是，比如说明天快到期、后天快到期的，优先用这些积分」

覆盖三层：
  1. quota_rank.parse_expire —— 各平台实测的 6 种到期格式统一成 epoch 秒；
  2. quota_rank.account_sort_key / urgency —— 免费层 > 付费层，同层到期升序，无到期垫底；
  3. openai_proxy._dsflash_channel_rank / _dsflash_pick —— 通道级排序与分层轮询
     （档内均匀轮转、档间优先，档内饱和才降档）。

运行：python -m pytest tests/test_quota_rank.py -q
"""
import itertools
import os
import sys
import time
import unittest
from unittest import mock

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
sys.path.insert(0, SRC)
sys.argv = [sys.argv[0]]

import quota_rank as qr          # noqa: E402
import openai_proxy as ox        # noqa: E402


def _cst(y, mo, d, h=0, mi=0, s=0):
    """东八区某时刻 → epoch 秒（测试里所有「到期」都按东八区造，避免本机时区影响）。"""
    return qr._tz_timestamp(y, mo, d, h, mi, s, 8)


class TestParseExpire(unittest.TestCase):
    """_exp_key 旧实现只认 `%Y-%m-%d %H:%M`，实测 6 种真实格式全返回 0.0 ——
    全部积分包到期时刻被视为「无到期」→ 排序退化成按账号名。这里逐一钉死。"""

    def test_wbai_cycle_end_time(self):
        # WB 国际版积分包 CycleEndTime：`2026-12-31 23:59:59`（无时区 → 本机时区）
        got = qr.parse_expire("2026-12-31 23:59:59")
        exp = qr._tz_timestamp(2026, 12, 31, 23, 59, 59, None)
        self.assertAlmostEqual(got, exp, delta=1)

    def test_officeace_iso_utc_millis(self):
        # OfficeACE 套餐 sku expired_time：`2026-12-31T23:59:59.000Z`
        got = qr.parse_expire("2026-12-31T23:59:59.000Z")
        self.assertAlmostEqual(got, _cst(2027, 1, 1, 7, 59, 59), delta=1)

    def test_lingxi_offset_plus8(self):
        # 灵犀 bonus expire_time：`2026-12-22T10:13:37+08:00`
        got = qr.parse_expire("2026-12-22T10:13:37+08:00")
        self.assertAlmostEqual(got, _cst(2026, 12, 22, 10, 13, 37), delta=1)

    def test_qwenwork_wallet_valid_to(self):
        # 千问办公 wallet valid_to：`2027-01-01T00:00:00+08:00`
        got = qr.parse_expire("2027-01-01T00:00:00+08:00")
        self.assertAlmostEqual(got, _cst(2027, 1, 1, 0, 0, 0), delta=1)

    def test_date_only_means_end_of_day(self):
        got = qr.parse_expire("2026-12-22")
        exp = qr._tz_timestamp(2026, 12, 22, 23, 59, 59, None)
        self.assertAlmostEqual(got, exp, delta=1)

    def test_epoch_seconds_and_millis(self):
        # WB resource 积分包 ExpireTime 是 epoch 秒；个别平台给毫秒
        self.assertEqual(qr.parse_expire(1798761599), 1798761599.0)
        self.assertEqual(qr.parse_expire(1798761599000), 1798761599.0)

    def test_garbage_returns_zero(self):
        for v in (None, "", "-", "null", "不是日期", 0, -1, True, {}):
            self.assertEqual(qr.parse_expire(v), 0.0, "输入 %r 应判无到期" % (v,))

    def test_other_offset(self):
        got = qr.parse_expire("2026-12-22T10:00:00-05:00")
        self.assertAlmostEqual(got, _cst(2026, 12, 22, 23, 0, 0), delta=1)


class TestUrgencyAndSortKey(unittest.TestCase):
    NOW = _cst(2026, 12, 21, 12, 0, 0)

    def test_urgency_picks_earliest_and_skips_empty(self):
        pk = [
            {"name": "A", "remain": 100, "expire": "2026-12-23T23:59:59+08:00"},
            {"name": "B", "remain": 0, "expire": "2026-12-21T13:00:00+08:00"},   # 余额 0 忽略
            {"name": "C", "remain": 50, "expire": "2026-12-22T10:00:00+08:00"},
            {"name": "D", "remain": 10, "expire": ""},                     # 无到期垫底
        ]
        u = qr.urgency(pk, now=self.NOW)
        self.assertEqual([i["name"] for i in u["items"]], ["C", "A", "D"])
        self.assertEqual(u["earliest"], qr.parse_expire("2026-12-22T10:00:00+08:00"))
        self.assertEqual(u["days_left"], 1)

    def test_expired_package_still_counts_earliest(self):
        u = qr.urgency([{"remain": 5, "expire": "2026-12-20T00:00:00+08:00"}], now=self.NOW)
        self.assertEqual(u["days_left"], 0)
        self.assertTrue(u["earliest"] < self.NOW)

    def test_free_beats_paid_regardless_of_expiry(self):
        # 付费积分明天就到期，但免费层仍必须排在前面（「优先用免费的」）
        free = {"prov": "officeace", "name": "hw1",
                "daily_free": {"remain": 100},
                "packages": [{"remain": 999, "expire": "2026-12-22T00:00:00+08:00"}]}
        paid = {"prov": "codearts", "name": "ca1",
                "packages": [{"remain": 1, "expire": "2026-12-21T13:00:00+08:00"}]}
        kf = qr.account_sort_key("officeace", "hw1", free, now=self.NOW)
        kp = qr.account_sort_key("codearts", "ca1", paid, now=self.NOW)
        self.assertEqual(kf[0], 0)
        self.assertEqual(kp[0], 1)
        self.assertLess(kf, kp)

    def test_same_tier_earlier_first(self):
        tomorrow = {"prov": "codearts", "name": "a",
                    "packages": [{"remain": 1, "expire": "2026-12-22T10:00:00+08:00"}]}
        day_after = {"prov": "codearts", "name": "b",
                     "packages": [{"remain": 1, "expire": "2026-12-23T10:00:00+08:00"}]}
        ka = qr.account_sort_key("codearts", "a", tomorrow, now=self.NOW)
        kb = qr.account_sort_key("codearts", "b", day_after, now=self.NOW)
        self.assertLess(ka, kb)

    def test_no_expiry_sorts_last_and_is_stable(self):
        no_exp = {"prov": "codearts", "name": "a", "packages": []}
        with_exp = {"prov": "codearts", "name": "z",
                    "packages": [{"remain": 1, "expire": "2026-12-30T10:00:00+08:00"}]}
        k1 = qr.account_sort_key("codearts", "a", no_exp, now=self.NOW)
        k2 = qr.account_sort_key("codearts", "z", with_exp, now=self.NOW)
        self.assertTrue(k1[1])          # exp == 0 标记
        self.assertFalse(k2[1])
        self.assertGreater(k1, k2)      # 无到期垫底

    def test_wbai_free_models_raise_to_free_tier(self):
        # WB 国际版限免行（x0.00）在 free_models 里带 until → 免费层
        ent = {"prov": "wbai", "name": "wb1",
               "free_models": [{"model": "deepseek-v4.1-flash", "free": True,
                                "until": "2027-01-01T00:00:00+08:00", "note": "限免中"}],
               "packages": [{"remain": 0, "expire": ""}]}
        k = qr.account_sort_key("wbai", "wb1", ent, now=self.NOW)
        self.assertEqual(k[0], 0)
        self.assertEqual(k[2], qr.parse_expire("2027-01-01T00:00:00+08:00"))

    def test_wbai_expired_promo_is_not_free(self):
        ent = {"prov": "wbai", "name": "wb1",
               "free_models": [{"model": "deepseek-v4.1-flash", "free": True,
                                "until": "2026-12-20T00:00:00+08:00", "note": "限免中",
                                "days_left": 0}],
               "packages": [{"remain": 5, "expire": "2026-12-30T00:00:00+08:00"}]}
        k = qr.account_sort_key("wbai", "wb1", ent, now=self.NOW)
        self.assertEqual(k[0], 1, "活动过期后必须退回付费层")

    def test_qwenwork_wallet_batches_replace_summary_row(self):
        # packages 汇总行带「最早 wallet」的 expire，会把总额误当整天到期；
        # 必须用 extra.wallet_batches 逐笔参与核算。
        ent = {"prov": "qwenwork", "name": "qw",
               "packages": [{"name": "办公积分", "remain": 3000,
                             "expire": "2027-01-01T00:00:00+08:00"}],
               "extra": {"wallet_batches": [
                   {"balance": 1000, "valid_to": "2026-12-22T00:00:00+08:00"},
                   {"balance": 2000, "valid_to": "2027-01-01T00:00:00+08:00"}]}}
        u = qr.urgency(qr._batches_of(ent), now=self.NOW)
        self.assertEqual(u["earliest"], _cst(2026, 12, 22, 0, 0, 0))
        self.assertEqual(len(u["items"]), 2)


class TestDsflashChannelRank(unittest.TestCase):
    """通道级：同一 WB 账号挂「免费限免行」与「-sg 付费行」两条通道，
    免费层必须按*行*判，不能拿账号级 free_models 把付费行也抬成免费层。"""

    ENT = {"token": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.sig"}

    def _row(self, **kw):
        base = {"prov": "wbai", "name": "wb1", "ok": True,
                "packages": [{"remain": 500, "expire": "2026-12-31 23:59:59"}],
                "free_models": [{"model": "deepseek-v4.1-flash", "free": True,
                                 "until": "2027-01-01T00:00:00+08:00", "note": "限免中"}]}
        base.update(kw)
        return base

    def _rank(self, ch, row):
        with mock.patch.object(ox, "_dsflash_quota_row", return_value=row):
            return ox._dsflash_channel_rank(ch)

    def test_wbai_free_row_beats_paid_sg_row(self):
        row = self._row()
        free_ch = {"prov": "wbai", "name": "wb1", "ent": self.ENT,
                   "model": "deepseek-v4.1-flash", "weight": 1.0,
                   "key": ("wbai", "wb1", "deepseek-v4.1-flash")}
        paid_ch = {"prov": "wbai", "name": "wb1", "ent": self.ENT,
                   "model": "deepseek-v4.1-flash-sg", "weight": 1.0,
                   "key": ("wbai", "wb1", "deepseek-v4.1-flash-sg")}
        kf = self._rank(free_ch, row)
        kp = self._rank(paid_ch, row)
        self.assertEqual(kf[0], 0)
        self.assertEqual(kp[0], 1, "-sg 付费行不能被账号级限免抬成免费层")
        self.assertLess(kf, kp)

    def test_wbai_free_row_free_even_without_warm_cache(self):
        # 额度缓存还没预热（{}）时，免费行通道本身仍是免费层的直接证据
        ch = {"prov": "wbai", "name": "wb1", "ent": self.ENT,
              "model": "deepseek-v4.1-flash", "weight": 1.0,
              "key": ("wbai", "wb1", "deepseek-v4.1-flash")}
        k = self._rank(ch, {})
        self.assertEqual(k[0], 0)

    def test_daily_free_boosts_officeace_channel_tier(self):
        """2026-12-22 用户定案「负载均衡优先免费」：OfficeACE 的每日签到积分
        （daily_free，每号每日 50 分）就是发给 DS 行的免费额度，且果办在 DS 池里
        只有**一条模型行**（deepseek-v4.1-flash），不存在「同账号多行被误抬」。
        旧实现一律 pop 掉 daily_free → 果办被判付费层，排到「明天到期的灵犀智点」
        后面，与用户「优先免费」相悖（实测 8793：rank1=lingxi paid、rank2=果办 free）。
        故仅对 officeace 放行；wbai 等多行平台仍按行判（见下一条用例）。"""
        row = {"prov": "officeace", "name": "hw1", "ok": True,
               "daily_free": {"remain": 100},
               "packages": [{"remain": 100, "expire": "2027-01-01T00:00:00+08:00"}]}
        ch = {"prov": "officeace", "name": "hw1", "ent": self.ENT,
              "model": "deepseek-v4.1-flash", "weight": 1.0,
              "key": ("officeace", "hw1", "deepseek-v4.1-flash")}
        k = self._rank(ch, row)
        self.assertEqual(k[0], 0, "果办有每日免费额度 → 免费层（优先花免费的）")

    def test_daily_free_not_boost_wbai_model_rows(self):
        """wbai 一个账号挂多条模型行：daily_free 不能把整号所有行都抬成免费层
        （否则 -sg 付费行会排到免费限免行前面）。故 wbai 仍按行判。"""
        row = {"prov": "wbai", "name": "wb1", "ok": True,
               "daily_free": {"remain": 100},
               "packages": [{"remain": 100, "expire": "2027-01-01T00:00:00+08:00"}]}
        ch = {"prov": "wbai", "name": "wb1", "ent": self.ENT,
              "model": "deepseek-v4.1-flash-sg", "weight": 1.0,
              "key": ("wbai", "wb1", "deepseek-v4.1-flash-sg")}
        k = self._rank(ch, row)
        self.assertEqual(k[0], 1, "-sg 付费行不能被账号级 daily_free 抬成免费层")


class TestDsflashPickTieredRoundRobin(unittest.TestCase):
    """分层轮询：档 = (tier, expire)。档内均匀、档间优先、档内饱和才降档。"""

    def setUp(self):
        self._rr = ox._DSFLASH_RR
        ox._DSFLASH_RR = itertools.count()
        self._conn = dict(ox._DSFLASH_CONN)
        ox._DSFLASH_CONN.clear()
        self._strategy = ox.DSFLASH_STRATEGY
        ox.DSFLASH_STRATEGY = "round_robin"

    def tearDown(self):
        ox._DSFLASH_RR = self._rr
        ox._DSFLASH_CONN.clear()
        ox._DSFLASH_CONN.update(self._conn)
        ox.DSFLASH_STRATEGY = self._strategy

    def _ch(self, prov, name, model="m"):
        return {"prov": prov, "name": name, "ent": {},
                "model": model, "weight": 1.0, "key": (prov, name, model)}

    def test_prefers_free_tier(self):
        free = [self._ch("wbai", "wb%d" % i) for i in range(2)]
        paid = [self._ch("codearts", "ca%d" % i) for i in range(2)]

        def rank(ch):
            base = 0 if ch["prov"] == "wbai" else 2
            return (base, base, 1000.0, ch["prov"], ch["name"], ch["model"])

        with mock.patch.object(ox, "_dsflash_channel_rank", side_effect=rank), \
                mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            picked = [ox._dsflash_pick(free + paid)["name"] for _ in range(6)]
        self.assertTrue(all(p.startswith("wb") for p in picked), picked)
        self.assertEqual(len(set(picked)), 2, "档内必须轮转，不能只打一个号")

    def test_earlier_expiry_tier_wins(self):
        soon = self._ch("codearts", "soon")
        late = self._ch("codearts", "late")
        ranking = {("soon",): (1, 1798000000.0, 1798000000.0, "codearts", "soon", "m"),
                   ("late",): (1, 1799000000.0, 1799000000.0, "codearts", "late", "m")}
        with mock.patch.object(ox, "_dsflash_channel_rank",
                               side_effect=lambda ch: ranking[(ch["name"],)]), \
                mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            picked = [ox._dsflash_pick([soon, late])["name"] for _ in range(4)]
        self.assertEqual(picked, ["soon"] * 4)

    def test_spills_to_next_tier_when_saturated(self):
        soon = self._ch("codearts", "soon")
        late = self._ch("codearts", "late")
        ranking = {("soon",): (1, 1798000000.0, 1798000000.0, "codearts", "soon", "m"),
                   ("late",): (1, 1799000000.0, 1799000000.0, "codearts", "late", "m")}
        # soon 已达并发上限（codearts 默认上限 64；直接把它打到 64）
        ox._DSFLASH_CONN[soon["key"]] = ox._DSFLASH_MAX_CONN.get("codearts", 64)
        with mock.patch.object(ox, "_dsflash_channel_rank",
                               side_effect=lambda ch: ranking[(ch["name"],)]), \
                mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            got = ox._dsflash_pick([soon, late])
        self.assertEqual(got["name"], "late")

    def test_cooling_channel_skipped(self):
        a, b = self._ch("codearts", "a"), self._ch("codearts", "b")
        cooling = {"a"}
        with mock.patch.object(ox, "_dsflash_channel_rank",
                               side_effect=lambda ch: (1, 1798000000.0, 0.0, ch["prov"],
                                                       ch["name"], ch["model"])), \
                mock.patch.object(ox, "_dsflash_cooling",
                                  side_effect=lambda p, n, m: n in cooling):
            got = [ox._dsflash_pick([a, b])["name"] for _ in range(3)]
        self.assertEqual(got, ["b"] * 3)

    def test_all_cooling_returns_none(self):
        a = self._ch("codearts", "a")
        with mock.patch.object(ox, "_dsflash_cooling", return_value=True):
            self.assertIsNone(ox._dsflash_pick([a]))

    def test_all_saturated_falls_back_to_least_conn(self):
        a, b = self._ch("codearts", "a"), self._ch("codearts", "b")
        cap = ox._DSFLASH_MAX_CONN.get("codearts", 64)
        ox._DSFLASH_CONN[a["key"]] = cap + 5
        ox._DSFLASH_CONN[b["key"]] = cap + 1
        with mock.patch.object(ox, "_dsflash_channel_rank",
                               side_effect=lambda ch: (1, 1798000000.0, 0.0, ch["prov"],
                                                       ch["name"], ch["model"])), \
                mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            got = ox._dsflash_pick([a, b])
        self.assertEqual(got["name"], "b", "全档饱和时退化到最少连接")


class TestWbaiPromoResolve(unittest.TestCase):
    """`@deepseek_free` 哨兵：活动在 → 解析出免费行；活动过期/目录拉不到 → 空串退出。"""

    def test_resolve_picks_free_ds_row(self):
        ent = {"token": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.sig"}
        promos = [{"model": "deepseek-v4.1-flash", "days_left": 11,
                   "until": "2027-01-01T00:00:00+08:00"}]
        with mock.patch.object(ox, "_wbai_free_ds_models",
                               return_value=["deepseek-v4.1-flash"]), \
                mock.patch.object(ox.wai, "promo_state", return_value=(promos, None, 0)):
            self.assertEqual(ox._wbai_resolve_dsflash_model("@deepseek_free", ent, "wb1"),
                             "deepseek-v4.1-flash")

    def test_resolve_returns_empty_when_promo_gone(self):
        with mock.patch.object(ox, "_wbai_free_ds_models", return_value=[]), \
                mock.patch.object(ox.wai, "promo_state", return_value=([], None, 0)):
            self.assertEqual(ox._wbai_resolve_dsflash_model("@deepseek_free",
                                                            {}, "wb1"), "")

    def test_chain_prepends_promo_models_first(self):
        ent = {"token": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.sig"}
        ids = {"deepseek-v4.1-flash", "default-model", "glm-5"}
        promos = [{"model": "deepseek-v4.1-flash", "days_left": 11}]
        with mock.patch.object(ox.wai, "gw_models",
                               return_value=[{"id": i, "credits": 0 if i.startswith("deepseek") else 1}
                                             for i in ids]), \
                mock.patch.object(ox.wai, "promo_state", return_value=(promos, None, 0)):
            chain = ox._wbai_chain(ent, None)
        self.assertEqual(chain[0], "deepseek-v4.1-flash", "限免行必须在 auto 链最前")

    def test_chain_no_promo_when_catalog_empty(self):
        # 目录拉不到（ids 为空）时不能凭 promo_state 凭空塞模型
        with mock.patch.object(ox.wai, "gw_models", side_effect=RuntimeError("boom")), \
                mock.patch.object(ox.wai, "promo_state",
                                  return_value=([{"model": "deepseek-v4.1-flash",
                                                  "days_left": 3}], None, 0)):
            chain = ox._wbai_chain({"token": "x"}, None)
        self.assertIn("default-model", chain)


if __name__ == "__main__":
    unittest.main()
