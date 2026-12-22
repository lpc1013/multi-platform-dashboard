# -*- coding: utf-8 -*-
"""分级回退 + 误冷却修复单测（2026-12-22 用户要求）。

用户口径：
  · 负载均衡首要目标是「有求必应、输出流畅」；
  · 第一优先档（免费层 / 到期最近）正常时一直用它；
  · 该档被限流 / 冷却 / 风控 / 饱和时，自动顺延到第二优先档 → 第三档…；
  · 「最多可以切到哪一档」可配置（DSFLASH_FALLBACK_DEPTH：0 不限 / 1 只用第一档 / …）；
  · 前面档恢复后，下一请求应自动回到它（档序每轮实时重算，冷却到期自然回落）。

另含两条「误冷却」修复回归：
  · 灵犀 AIError（HTTP 200 外壳）是请求级拒绝 → 不冷却账号、400 透传；
  · WB 国际版 11140 request illegal 是请求级拒绝 → 不冷却账号（旧代码冻结 1800s）。
"""
import itertools
import os
import sys
import unittest
from unittest import mock

sys.argv = [sys.argv[0]]  # registry.py 会把 argv[1] 当端口读，先清掉
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import openai_proxy as ox          # noqa: E402
import platforms.lingxi as lx      # noqa: E402


def _ch(prov, name, model="m", weight=1.0):
    return {"prov": prov, "name": name, "ent": {}, "model": model,
            "weight": weight, "key": (prov, name, model)}


class TestFallbackCandidates(unittest.TestCase):
    """`_dsflash_candidates`：按优先档从高到低生成候选，受 depth 约束。"""

    def setUp(self):
        self._rr = ox._DSFLASH_RR
        ox._DSFLASH_RR = itertools.count()
        self._conn = dict(ox._DSFLASH_CONN)
        ox._DSFLASH_CONN.clear()
        self._strat = ox.DSFLASH_STRATEGY
        ox.DSFLASH_STRATEGY = "round_robin"
        self._depth = ox.DSFLASH_FALLBACK_DEPTH
        ox.DSFLASH_FALLBACK_DEPTH = 3

    def tearDown(self):
        ox._DSFLASH_RR = self._rr
        ox._DSFLASH_CONN.clear()
        ox._DSFLASH_CONN.update(self._conn)
        ox.DSFLASH_STRATEGY = self._strat
        ox.DSFLASH_FALLBACK_DEPTH = self._depth

    def _rank_fn(self, table):
        return lambda ch: table[(ch["name"],)]

    def test_first_tier_first_and_order(self):
        # 三个档：免费层 tier0 expire=100；付费层 expire=200；付费层 expire=300
        table = {
            ("free",): (0, 100.0, 100.0, "wbai", "free", "m"),
            ("soon",): (1, 200.0, 200.0, "codearts", "soon", "m"),
            ("late",): (1, 300.0, 300.0, "officeace", "late", "m"),
        }
        live = [_ch("wbai", "free"), _ch("codearts", "soon"), _ch("officeace", "late")]
        with mock.patch.object(ox, "_dsflash_channel_rank",
                              side_effect=self._rank_fn(table)), \
             mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            got = [c["name"] for c in ox._dsflash_candidates(live)]
        self.assertEqual(got, ["free", "soon", "late"])

    def test_depth_caps_fallback(self):
        # depth=1：只能给第一档（free），「最多可切到哪里」有上限
        table = {
            ("free",): (0, 100.0, 100.0, "wbai", "free", "m"),
            ("soon",): (1, 200.0, 200.0, "codearts", "soon", "m"),
            ("late",): (1, 300.0, 300.0, "officeace", "late", "m"),
        }
        live = [_ch("wbai", "free"), _ch("codearts", "soon"), _ch("officeace", "late")]
        with mock.patch.object(ox, "_dsflash_channel_rank",
                              side_effect=self._rank_fn(table)), \
             mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            got1 = [c["name"] for c in ox._dsflash_candidates(live, depth=1)]
            got2 = [c["name"] for c in ox._dsflash_candidates(live, depth=2)]
            got0 = [c["name"] for c in ox._dsflash_candidates(live, depth=0)]
        self.assertEqual(got1, ["free"])
        self.assertEqual(got2, ["free", "soon"])
        self.assertEqual(got0, ["free", "soon", "late"])

    def test_cooling_first_tier_spills_to_next(self):
        # 第一档冷却（被限流/风控）→ 自动顺延第二档；恢复后（冷却清掉）回到第一档
        table = {
            ("free",): (0, 100.0, 100.0, "wbai", "free", "m"),
            ("soon",): (1, 200.0, 200.0, "codearts", "soon", "m"),
        }
        live = [_ch("wbai", "free"), _ch("codearts", "soon")]
        with mock.patch.object(ox, "_dsflash_channel_rank",
                              side_effect=self._rank_fn(table)):
            with mock.patch.object(ox, "_dsflash_cooling",
                                   side_effect=lambda p, n, m: n == "free"):
                got = [c["name"] for c in ox._dsflash_candidates(live)]
            self.assertEqual(got, ["soon"], "第一档冷却时应顺延到第二档")
            # 冷却到期 → 重新回到第一档
            with mock.patch.object(ox, "_dsflash_cooling", return_value=False):
                got2 = [c["name"] for c in ox._dsflash_candidates(live)]
            self.assertEqual(got2, ["free", "soon"], "恢复后应自动回到第一优先档")

    def test_tried_filter_prevents_retry(self):
        table = {("a",): (1, 100.0, 100.0, "codearts", "a", "m"),
                 ("b",): (1, 200.0, 200.0, "codearts", "b", "m")}
        live = [_ch("codearts", "a"), _ch("codearts", "b")]
        with mock.patch.object(ox, "_dsflash_channel_rank",
                              side_effect=self._rank_fn(table)), \
             mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            got = [c["name"] for c in ox._dsflash_candidates(live, tried={("codearts", "a", "m")})]
        self.assertEqual(got, ["b"])

    def test_fallback_depth_setter_validation(self):
        self.assertEqual(ox.set_dsflash_fallback_depth(2), 2)
        self.assertEqual(ox.set_dsflash_fallback_depth(0), 0)
        with self.assertRaises(ValueError):
            ox.set_dsflash_fallback_depth(-1)
        with self.assertRaises(ValueError):
            ox.set_dsflash_fallback_depth("abc")
        ox.DSFLASH_FALLBACK_DEPTH = 3

    def test_saturation_spills_within_tier(self):
        # 档内饱和（in_flight >= max_conn）不影响换号：档内候选仍全部给出（由上层拿槽位决定）
        table = {("a",): (1, 100.0, 100.0, "codearts", "a", "m"),
                 ("b",): (1, 100.0, 100.0, "codearts", "b", "m")}
        live = [_ch("codearts", "a"), _ch("codearts", "b")]
        ox._DSFLASH_CONN[("codearts", "a", "m")] = 999      # 饱和
        with mock.patch.object(ox, "_dsflash_channel_rank",
                              side_effect=self._rank_fn(table)), \
             mock.patch.object(ox, "_dsflash_cooling", return_value=False):
            got = [c["name"] for c in ox._dsflash_candidates(live)]
        self.assertEqual(got, ["b"], "饱和号应排到未饱和号之后/被档内过滤")


class TestMisCoolFix(unittest.TestCase):
    """误冷却修复：请求级错误不把好账号拉黑。"""

    def setUp(self):
        self._pool = {p: dict(v) for p, v in ox._POOL_COOL.items()}
        self._ml = dict(ox._WBAI_ML_COOL)
        ox._POOL_COOL.clear()
        ox._WBAI_ML_COOL.clear()

    def tearDown(self):
        ox._POOL_COOL.clear(); ox._POOL_COOL.update(self._pool)
        ox._WBAI_ML_COOL.clear(); ox._WBAI_ML_COOL.update(self._ml)

    def test_lingxi_aierror_not_cooled(self):
        ch = _ch("lingxi", "18084170623", "deepseek-v4.1-flash-1214")
        with mock.patch("server.log"):
            ox._dsflash_cool(ch, 502, "灵犀上游错误 200：AIError AI服务异常")
        self.assertEqual(ox._POOL_COOL.get("lingxi") or {}, {},
                         "AIError 是请求级拒绝，不应冷却账号")

    def test_wbai_11140_not_cooled(self):
        ch = _ch("wbai", "WB国际·lpc1013", "deepseek-v4.1-flash")
        with mock.patch("server.log"):
            ox._dsflash_cool(ch, 403, '{"code":11140,"msg":"request illegal","requestId":"x"}')
        self.assertEqual(ox._POOL_COOL.get("wbai") or {}, {},
                         "11140 request illegal 是请求级拒绝，不应把整号冻结 1800s")

    def test_wbai_11140_err_kind_is_request(self):
        line = 'data: {"code":11140,"msg":"request illegal","requestId":"x"}'
        self.assertEqual(ox._wbai_err_kind(line), "request")

    def test_lingxi_classify_aierror_is_request_level(self):
        st, msg = lx._classify(200, "AIError AI服务异常")
        self.assertEqual(st, 400, "AIError 应映射 400（请求级），不是 502（账号级）")
        self.assertIn("AIError", msg)


if __name__ == "__main__":
    unittest.main()
