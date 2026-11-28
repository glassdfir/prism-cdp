import asyncio
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import lookup  # noqa: E402
import prism_cdp  # noqa: E402


class TestNormalizers(unittest.TestCase):
    def test_extract_ip_variants(self):
        self.assertEqual(str(lookup.extract_ip("10.0.1.21")), "10.0.1.21")
        self.assertEqual(str(lookup.extract_ip("10.0.1[.]21")), "10.0.1.21")
        self.assertEqual(str(lookup.extract_ip("10.0.1.21:443")), "10.0.1.21")
        self.assertEqual(str(lookup.extract_ip("hxxps://10.0.1[.]21:8443/path")), "10.0.1.21")
        self.assertEqual(str(lookup.extract_ip("[2001:db8::1]:443")), "2001:db8::1")
        self.assertEqual(str(lookup.extract_ip("2001[:]db8[:][:]1")), "2001:db8::1")
        self.assertIsNone(lookup.extract_ip("not-an-ip"))

    def test_extract_domain_variants(self):
        self.assertEqual(lookup.extract_domain("Files.Example."), "files.example")
        self.assertEqual(lookup.extract_domain("a.b.files[.]example"), "a.b.files.example")
        self.assertEqual(lookup.extract_domain("hxxps://a.files[.]example:8443/drop.exe"), "a.files.example")
        self.assertIsNone(lookup.extract_domain("10.0.1.21"))
        self.assertIsNone(lookup.extract_domain("localhost"))

    def test_extract_host_and_user(self):
        self.assertEqual(lookup.extract_host_candidates("WKS-01.corp.local"), ["wks-01.corp.local", "wks-01"])
        self.assertEqual(lookup.extract_user_candidates(r"CORP\VPenn"), [r"corp\vpenn", "vpenn"])
        self.assertEqual(lookup.extract_user_candidates("vpenn@corp.com"), ["vpenn@corp.com", "vpenn"])


class TestLookupEngine(unittest.TestCase):
    def test_bundled_examples_multi_table(self):
        eng = lookup.LookupEngine([
            str(ROOT / "examples" / "subnets.csv"),
            str(ROOT / "examples" / "assets.csv"),
            str(ROOT / "examples" / "domains.csv"),
        ])
        eng.load()
        self.assertEqual(len(eng.tables), 3)

        # 10.0.1.21 matches exact IP in assets.csv (rank 0) AND /24 (over /16) in subnets.csv (rank 1)
        hits = eng.lookup("10.0.1.21")
        self.assertEqual([h["source"] for h in hits], ["assets", "subnets"])
        self.assertEqual(hits[0]["name"], "Virginia Penn's laptop")
        self.assertEqual(hits[0]["extra"]["hostname"], "WKS-01")
        self.assertEqual(hits[0]["extra"]["user"], "vpenn")
        self.assertEqual(hits[1]["name"], "Finance VLAN")
        self.assertEqual(hits[1]["matchedKey"], "10.0.1.0/24")

        # Defanged IPv4 + port
        hits_port = eng.lookup("10.0.1[.]21:443")
        self.assertEqual(len(hits_port), 2)
        self.assertEqual(hits_port[0]["name"], "Virginia Penn's laptop")

        # IPv6 CIDR
        hits_v6 = eng.lookup("2001:db8::42")
        self.assertEqual(len(hits_v6), 1)
        self.assertEqual(hits_v6[0]["name"], "IPv6 docs range")

        # Multi-column asset lookup via hostname FQDN and DOMAIN\user
        h_host = eng.lookup("WKS-01.corp.local")
        self.assertEqual(h_host[0]["name"], "Virginia Penn's laptop")
        self.assertEqual(h_host[0]["extra"]["ip"], "10.0.1.21")

        h_user = eng.lookup(r"CORP\vpenn")
        self.assertEqual(h_user[0]["name"], "Virginia Penn's laptop")
        self.assertEqual(h_user[0]["extra"]["hostname"], "WKS-01")

        # Domain longest-suffix match from URL
        h_url = eng.lookup("hxxps://dl.files[.]example/invoice.lnk")
        self.assertEqual(len(h_url), 1)
        self.assertEqual(h_url[0]["name"], "Staging drop host")
        self.assertEqual(h_url[0]["matchedKey"], "files.example")

    def test_directory_hashes_prefixes_globs_regex_and_scoping(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "01_hashes.csv").write_text(
                "sha256,name,color,desc\n"
                + "a" * 64 + ",Known bad loader,#ef5b5b,Dropper hash\n",
                encoding="utf-8",
            )
            (d / "02_paths.csv").write_text(
                "path,name,desc\n"
                "C:\\Windows\\Temp,Windows Temp,Staging folder\n"
                "C:\\Windows\\Temp\\Sub,Deep Temp,More specific folder\n",
                encoding="utf-8",
            )
            (d / "03_globs.csv").write_text(
                "glob,name,desc\n"
                "WKS-FIN-*,Finance Endpoint,Finance naming convention\n",
                encoding="utf-8",
            )
            (d / "04_events.csv").write_text(
                "# name: Windows Events\n"
                "# only: Event ID\n"
                "# keys: code\n"
                "code,name,desc\n"
                "4625,Failed Logon,An account failed to log on\n",
                encoding="utf-8",
            )

            eng = lookup.LookupEngine([str(d)])
            eng.load()
            self.assertEqual(len(eng.tables), 4)

            # Hash match (case-insensitive)
            h_hash = eng.lookup("A" * 64)
            self.assertEqual(h_hash[0]["name"], "Known bad loader")

            # Prefix longest match + boundary check (Temp doesn't match Template)
            h_sub = eng.lookup(r"C:\Windows\Temp\Sub\evil.exe")
            self.assertEqual(h_sub[0]["name"], "Deep Temp")
            self.assertEqual(eng.lookup(r"C:\Windows\Template\ok.exe"), [])

            # Glob match
            h_glob = eng.lookup("wks-fin-09")
            self.assertEqual(h_glob[0]["name"], "Finance Endpoint")

            # Scoped table only fires for matching rule name
            self.assertEqual(eng.lookup("4625", rule_name="Port"), [])
            h_evt = eng.lookup("4625", rule_name="Event ID")
            self.assertEqual(len(h_evt), 1)
            self.assertEqual(h_evt[0]["source"], "Windows Events")
            self.assertEqual(h_evt[0]["name"], "Failed Logon")

            # Capture groups work
            h_grp = eng.lookup("src=wks-fin-04", groups={"l": ["wks-fin-04"], "n": {"host": "wks-fin-04"}})
            self.assertEqual(h_grp[0]["name"], "Finance Endpoint")

    def test_make_pin_rule_boundaries(self):
        eng = lookup.LookupEngine([
            str(ROOT / "examples" / "subnets.csv"),
            str(ROOT / "examples" / "domains.csv"),
        ])
        eng.load()

        # IPv4 pinned rule matches :port and src:ip, doesn't match 10.0.1.210
        res_ip = eng.lookup("10.0.1.21:443")[0]
        rule_ip = lookup.make_pin_rule("10.0.1.21:443", res_ip)
        rx_ip = re.compile(rule_ip["pattern"])
        self.assertIsNotNone(rx_ip.search("src:10.0.1.21:443"))
        self.assertIsNone(rx_ip.search("10.0.1.210"))
        self.assertIsNone(rx_ip.search("10.0.1.21.5"))

        # URL pinned via domain lookup extracts the domain cleanly
        res_dom = eng.lookup("https://dl.files.example/a.exe")[0]
        rule_dom = lookup.make_pin_rule("https://dl.files.example/a.exe", res_dom)
        rx_dom = re.compile(rule_dom["pattern"], re.I)
        self.assertIsNotNone(rx_dom.search("https://dl.files.example/other"))
        self.assertIsNone(rx_dom.search("notdl.files.example"))

    def test_controller_lookup_and_pin_flow(self):
        sent = []

        class FakeCDP:
            async def send(self, method, params=None, session=None, timeout=20):
                sent.append((method, params, session))
                return {"result": {"value": True}, "identifier": "sc1"}

        args = SimpleNamespace(
            off=False, verbose=False, rules=None, no_ui=False, context=0,
            no_copy=False, no_match=False,
            lookup=[str(ROOT / "examples" / "subnets.csv"), str(ROOT / "examples" / "assets.csv")],
        )
        prism = prism_cdp.Prism(FakeCDP(), args)
        prism.load_lookups(quiet=True)
        prism.contexts[("s1", 1)] = "f1"

        async def run():
            await prism.lookup_from_page("s1", 1, json.dumps({"reqId": 7, "match": "10.0.1.21", "rule": "IPv4"}))
            self.assertEqual(len(sent), 1)
            self.assertIn("_lookupResult(7,", sent[0][1]["expression"])
            self.assertIn("Virginia Penn's laptop", sent[0][1]["expression"])
            self.assertIn("Finance VLAN", sent[0][1]["expression"])

            # Pin the Finance VLAN result specifically
            await prism.pin_from_page("s1", 1, json.dumps({
                "reqId": 8,
                "match": "10.0.1.21",
                "rule": "IPv4",
                "result": {"source": "subnets", "matchedKey": "10.0.1.0/24", "name": "Finance VLAN"},
            }))
            self.assertEqual(len(prism.added), 1)
            self.assertEqual(prism.added[0]["name"], "Finance VLAN")

            # Pinning the same indicator again reports Already pinned without duplicating
            sent.clear()
            await prism.pin_from_page("s1", 1, json.dumps({
                "reqId": 9,
                "match": "10.0.1.21",
                "rule": "IPv4",
                "result": {"source": "subnets", "matchedKey": "10.0.1.0/24", "name": "Finance VLAN"},
            }))
            self.assertEqual(len(prism.added), 1)
            self.assertTrue(any("Already pinned" in p["expression"] for _, p, _ in sent))

        asyncio.run(run())


class TestLookupTableParsing(unittest.TestCase):
    """Header and comment handling found in review (2026-11-28)."""

    def write(self, d, name, text):
        p = Path(d) / name
        p.write_text(text, encoding="utf-8")
        return p

    def test_directives_keep_their_commas(self):
        with tempfile.TemporaryDirectory() as d:
            t = lookup.LookupTable(self.write(d, "keys.csv",
                "# keys: hostname, ip\n# only: IPv4, Case hosts\nhostname,ip,owner\nWKS-01,10.0.1.21,Finance\n"))
            self.assertEqual([(c, k) for c, _, k in t.key_specs], [("hostname", "host"), ("ip", "ip")])
            self.assertEqual(t.only, {"ipv4", "case hosts"})
            self.assertIsNotNone(t.query(["10.0.1.21"], rule_name="IPv4"))
            self.assertIsNotNone(t.query(["WKS-01"], rule_name="Case hosts"))

    def test_rows_starting_with_hash_below_the_header_are_data(self):
        with tempfile.TemporaryDirectory() as d:
            t = lookup.LookupTable(self.write(d, "colorfirst.csv",
                "color,cidr,name\n#ef5b5b,10.0.1.0/24,Finance VLAN\n# servers below\n#94a3b8,10.0.0.0/16,Corporate LAN\n"))
            self.assertEqual(t.count, 2)  # the note line is skipped, the two color-first rows are not
            self.assertEqual(t.query(["10.0.1.21"])["name"], "Finance VLAN")
            t = lookup.LookupTable(self.write(d, "channels.csv", "key,name\n#incident,IR channel\n"),
                                   explicit_keys=[("key", None)])
            self.assertEqual(t.query(["#incident"])["name"], "IR channel")

    def test_generic_headers_are_keys_only_when_asked(self):
        with tempfile.TemporaryDirectory() as d:
            warns = []
            t = lookup.LookupTable(self.write(d, "cmdb.csv",
                "hostname,id,address,name\nWKS-01,12,1 Main St,Virginia's laptop\n"), warn=warns.append)
            self.assertEqual([c for c, _, _ in t.key_specs], ["hostname"])
            self.assertEqual(warns, [])
            self.assertIsNone(t.query(["12"]))
            # an Address column that really holds addresses (a DHCP export) is still a key
            t = lookup.LookupTable(self.write(d, "dhcp.csv", "Address,Hostname\n10.0.1.21,WKS-01\n10.0.0.10,DC-01\n"))
            self.assertIn(("Address", "ip"), [(c, k) for c, _, k in t.key_specs])
            # and a generic column named in # keys: works
            t = lookup.LookupTable(self.write(d, "ids.csv", "# keys: id\nid,name\n4625,Failed logon\n"))
            self.assertEqual(t.query(["4625"])["name"], "Failed logon")


class TestPinSafety(unittest.TestCase):
    def test_pin_never_substitutes_a_different_entry(self):
        sent = []

        class FakeCDP:
            async def send(self, method, params=None, session=None, timeout=20):
                sent.append((method, params, session))
                return {"result": {"value": True}, "identifier": "sc1"}

        args = SimpleNamespace(off=False, verbose=False, rules=None, no_ui=False, context=0, no_copy=False,
                               no_match=False, lookup=[str(ROOT / "examples" / "subnets.csv")])
        prism = prism_cdp.Prism(FakeCDP(), args)
        prism.load_lookups(quiet=True)
        prism.contexts[("s1", 1)] = "f1"
        # The page asks to pin an entry the table no longer has (it changed after the hover)
        asyncio.run(prism.pin_from_page("s1", 1, json.dumps({
            "reqId": 3, "match": "10.0.1.21", "rule": "IPv4",
            "result": {"source": "subnets", "matchedKey": "10.9.0.0/16", "name": "Gone"},
        })))
        self.assertEqual(prism.added, [])
        self.assertTrue(any("Lookup changed" in p["expression"] for _, p, _ in sent))


class TestReviewThree(unittest.TestCase):
    """Second review of 2026-11-28."""

    def write(self, d, name, text):
        p = Path(d) / name
        p.write_text(text, encoding="utf-8")
        return p

    def test_name_column_named_in_keys_is_indexed(self):
        with tempfile.TemporaryDirectory() as d:
            t = lookup.LookupTable(self.write(d, "names.csv", "# keys: name\nname,desc\nWKS-01,Finance laptop\n"))
            self.assertEqual(t.count, 1)
            hit = t.query(["WKS-01"])
            self.assertIsNotNone(hit)
            self.assertEqual(hit["name"], "WKS-01")

    def test_malformed_bracket_urls_do_not_raise(self):
        bad = "http://evil[.com/a"
        self.assertIsNone(lookup.extract_ip(bad))
        self.assertIsNone(lookup.extract_domain(bad))
        self.assertEqual(lookup.extract_host_candidates(bad), [])
        eng = lookup.LookupEngine([str(ROOT / "examples" / n) for n in ("subnets.csv", "assets.csv", "domains.csv")])
        eng.load()
        self.assertEqual(eng.lookup(bad), [])

    def test_mid_file_comment_with_commas_is_a_note(self):
        with tempfile.TemporaryDirectory() as d:
            t = lookup.LookupTable(self.write(d, "hosts.csv",
                "hostname,desc\nwks-01,box\n# Finance, HR hosts\nfin-01,fin\n## Lab, test\nlab-01,lab\n"))
            self.assertEqual(t.count, 3)
            self.assertIsNone(t.query(["# Finance"]))
            # still data: a color-first row has no space after the #
            t = lookup.LookupTable(self.write(d, "colors.csv", "color,cidr,name\n#ef5b5b,10.0.1.0/24,Finance VLAN\n"))
            self.assertEqual(t.count, 1)

    def test_url_prefix_covers_query_and_fragment(self):
        with tempfile.TemporaryDirectory() as d:
            t = lookup.LookupTable(self.write(d, "urls.csv", "url_prefix,name\nhttps://x.example/login,Login page\n"))
            for url in ("https://x.example/login?id=1", "https://x.example/login#top", "https://x.example/login/next"):
                self.assertIsNotNone(t.query([url]), url)
            self.assertIsNone(t.query(["https://x.example/loginpage"]))

    def test_pin_rule_host_in_url_and_unicode_flag(self):
        res = {"kind": "host", "matchedValue": "http://WKS-01.corp.local/share", "name": "Finance laptop"}
        rule = lookup.make_pin_rule("http://WKS-01.corp.local/share", res)
        rx = re.compile(rule["pattern"], re.I)
        self.assertIsNotNone(rx.search("\\\\wks-01.corp.local\\c$"))  # the host anywhere, not only in that URL
        self.assertNotIn("share", rule["pattern"])
        patterns = [rule["pattern"],
                    lookup.make_pin_rule("WKS-01", {"kind": "host", "matchedValue": "WKS-01"})["pattern"],
                    lookup.make_pin_rule("C:\\Users\\Public Docs", {"kind": "prefix", "matchedValue": "C:\\Users\\Public Docs"})["pattern"],
                    lookup.make_pin_rule("evil-cdn.example", {"kind": "domain", "matchedValue": "evil-cdn.example"})["pattern"]]
        self.assertFalse(any("\\-" in p or "\\ " in p for p in patterns), patterns)
        node = shutil.which("node")
        if node:
            js = "for (const p of %s) new RegExp(p, 'u');" % json.dumps(patterns)
            r = subprocess.run([node, "-e", js], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_switched_off_rule_does_not_block_a_pin(self):
        sent = []

        class FakeCDP:
            async def send(self, method, params=None, session=None, timeout=20):
                sent.append((method, params, session))
                return {"result": {"value": True}, "identifier": "sc1"}

        args = SimpleNamespace(off=False, verbose=False, rules=None, no_ui=False, context=0, no_copy=False,
                               no_match=False, lookup=[str(ROOT / "examples" / "subnets.csv")])
        prism = prism_cdp.Prism(FakeCDP(), args)
        prism.load_lookups(quiet=True)
        prism.contexts[("s1", 1)] = "f1"
        res = prism.lookups.lookup("10.0.1.21", rule_name="IPv4")[0]
        off = dict(lookup.make_pin_rule("10.0.1.21", res), on=False)
        prism.rules = prism_cdp.normalize([off])
        asyncio.run(prism.pin_from_page("s1", 1, json.dumps({"reqId": 1, "match": "10.0.1.21", "rule": "IPv4",
            "result": {k: res[k] for k in ("source", "matchedKey", "name")}})))
        self.assertEqual(len(prism.added), 1)


class TestEngineJS(unittest.TestCase):
    JSC = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")

    def test_engine_syntax_and_stalls_checker(self):
        if not self.JSC.exists():
            self.skipTest("jsc not available on this platform")
        src = (ROOT / "engine.js").read_text(encoding="utf-8")
        # 1. Syntax check whole engine.js
        res = subprocess.run([str(self.JSC), "-e", f"new Function({json.dumps(src)})"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)

        # 2. Extract PROBES + stallsHere() and verify starter/case rules pass while ReDoS stalls
        m = re.search(r"const PROBES = .*?function stallsHere\(pattern, flags\)\s*\{.*?\n  \}", src, re.S)
        self.assertIsNotNone(m, "stallsHere() not found in engine.js")
        starter_rules = json.loads(prism_cdp.read_rules(ROOT / "starter.csv"))["rules"]
        case_rules = json.loads(prism_cdp.read_rules(ROOT / "examples" / "case01.csv"))["rules"]
        safe = [(r["pattern"], r["flags"]) for r in starter_rules + case_rules]
        script = (
            "const performance = { now: () => Date.now() };\n"
            + m.group(0)
            + f"\nconst safe = {json.dumps(safe)};"
            + "\nfor (const [p, f] of safe) if (stallsHere(p, f)) throw new Error('False positive: ' + p);"
            + "\nif (!stallsHere('(a+)+$', '')) throw new Error('Missed ReDoS: (a+)+$');"
        )
        res = subprocess.run([str(self.JSC), "-e", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)


if __name__ == "__main__":
    unittest.main()
