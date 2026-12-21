# -*- coding: utf-8 -*-
"""doubao_trusted 纯函数单测（2026-11-25）。

不拉真浏览器，只测：
  - Cookie 对解析 _parse_pairs
  - Profile 目录派生 _profile_dir_for（消毒/确定性/防撞）
  - 播种计划 _plan_seed（已有 sessionid 不重复播种）
  - 文案命中 _contains_any
  - CDP 存活探测 _cdp_ok（死端口=False，且不尊环境代理）
  - 端口映射 _ports_save/_load 原子往返
"""
import os
import sys
import unittest
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

import doubao_trusted as dt


class TestParsePairs(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(dt._parse_pairs("a=1; b=2"),
                         [("a", "1"), ("b", "2")])

    def test_junk_segments_dropped(self):
        self.assertEqual(dt._parse_pairs("  ; a=1 ; ; =x ; c "),
                         [("a", "1")])

    def test_value_with_equals(self):
        self.assertEqual(dt._parse_pairs("k=v=1"),
                         [("k", "v=1")])

    def test_empty(self):
        self.assertEqual(dt._parse_pairs(""), [])
        self.assertEqual(dt._parse_pairs(None), [])


class TestProfileDir(unittest.TestCase):
    def test_deterministic(self):
        self.assertEqual(dt._profile_dir_for("豆包·123456"),
                         dt._profile_dir_for("豆包·123456"))

    def test_different_names_differ(self):
        self.assertNotEqual(dt._profile_dir_for("豆包·1"),
                            dt._profile_dir_for("豆包·2"))

    def test_illegal_chars_sanitized(self):
        d = dt._profile_dir_for('a/b\\c:d*e?f"g<h>i|j k')
        self.assertNotIn("/", os.path.basename(d))
        self.assertNotIn("\\", os.path.basename(d))
        self.assertTrue(os.path.basename(d).startswith("a_b_c_"))

    def test_inside_profile_root(self):
        d = dt._profile_dir_for("x")
        self.assertTrue(d.startswith(dt.PROFILE_ROOT))


class TestPlanSeed(unittest.TestCase):
    PAIRS = [("sessionid", "abc"), ("uid_tt", "u1"), ("odin_tt", "o1")]

    def test_seed_when_no_session(self):
        got = dt._plan_seed(set(), self.PAIRS)
        self.assertEqual(len(got), 3)
        self.assertTrue(all(c["domain"] == ".doubao.com" for c in got))

    def test_no_seed_when_session_exists(self):
        self.assertEqual(dt._plan_seed({"sessionid", "x"}, self.PAIRS), [])

    def test_empty_pairs(self):
        self.assertEqual(dt._plan_seed(set(), []), [])


class TestContainsAny(unittest.TestCase):
    def test_hit(self):
        self.assertTrue(dt._contains_any("签到成功，获得 200 额度", ("签到成功",)))
        self.assertTrue(dt._contains_any("已签到", ("签到成功", "已签到")))

    def test_miss(self):
        self.assertFalse(dt._contains_any("活动页", ("签到成功",)))
        self.assertFalse(dt._contains_any("", ("签到成功",)))
        self.assertFalse(dt._contains_any("x", ()))


class TestCdpProbe(unittest.TestCase):
    def test_dead_port_returns_false(self):
        self.assertFalse(dt._cdp_ok(1, timeout=0.3))


class TestPortsMap(unittest.TestCase):
    def test_roundtrip_atomic(self):
        tmp = os.path.join(tempfile.mkdtemp(prefix="dbtr-"), "ports.json")
        old = dt.PORTS_FILE
        dt.PORTS_FILE = tmp
        try:
            self.assertEqual(dt._ports_load(), {})          # 不存在 → 空
            dt._ports_save({"c:/x/profile": 9333})
            self.assertEqual(dt._ports_load(), {"c:/x/profile": 9333})
            self.assertFalse(os.path.exists(tmp + ".tmp"))  # 原子写不留临时件
        finally:
            dt.PORTS_FILE = old

    def test_corrupt_file_returns_empty(self):
        tmp = os.path.join(tempfile.mkdtemp(prefix="dbtr-"), "ports.json")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("{broken")
        old = dt.PORTS_FILE
        dt.PORTS_FILE = tmp
        try:
            self.assertEqual(dt._ports_load(), {})
        finally:
            dt.PORTS_FILE = old


class TestBrowserDiscovery(unittest.TestCase):
    def test_finds_real_browser_on_windows(self):
        # 本机（Windows）必装 Chrome 或 Edge 之一；非 Windows 环境允许 None
        if sys.platform != "win32":
            self.skipTest("non-windows")
        self.assertTrue(dt.find_browser() and os.path.isfile(dt.find_browser()))


if __name__ == "__main__":
    unittest.main()
