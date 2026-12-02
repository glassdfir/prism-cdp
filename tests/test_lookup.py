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


def run_js(script):
    """Run a JavaScript snippet with node or JavaScriptCore; None when neither is available."""
    node = shutil.which("node")
    jsc = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
    if node:
        return subprocess.run([node, "-e", script], capture_output=True, text=True)
    if jsc.exists():
        return subprocess.run([str(jsc), "-e", script.replace("console.log", "print")], capture_output=True, text=True)
    return None


class TestHighlightDirective(unittest.TestCase):
    """`# highlight:` makes a lookup table highlight its own keys (2026-12-01)."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)

    def write(self, name, text):
        p = Path(self.d) / name
        p.write_text(text, encoding="utf-8")
        return p

    def js_matches(self, rule, text):
        script = (f"const re = new RegExp({json.dumps(rule['pattern'])}, {json.dumps(rule['flags'] + 'g')});"
                  f"console.log(JSON.stringify([...{json.dumps(text)}.matchAll(re)].map((m) => m[0])));")
        res = run_js(script)
        if res is None:
            self.skipTest("no JavaScript runtime (node or jsc)")
        self.assertEqual(res.returncode, 0, res.stderr)
        return json.loads(res.stdout.strip().splitlines()[-1])

    def test_acronyms_whole_word_and_case(self):
        t = lookup.LookupTable(ROOT / "examples" / "acronyms.csv")
        self.assertEqual(t.name, "Acronyms")
        self.assertTrue(t.case_sensitive)
        rules = t.highlight_rules()
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["flags"], "")
        self.assertEqual(rules[0]["name"], "Acronyms")
        text = "The AD team (IR) saw ADMIN, FIRE, read, ad, AD-joined hosts, EDR alerts, PoC and POC but not poc, C2 not C2C."
        self.assertEqual(self.js_matches(rules[0], text), ["AD", "IR", "AD", "EDR", "PoC", "POC", "C2"])

    def test_case_sensitive_lookup_keeps_rows_apart(self):
        t = lookup.LookupTable(ROOT / "examples" / "acronyms.csv")
        self.assertEqual(t.query(["PoC"])["desc"], "Proof of Concept")
        self.assertEqual(t.query(["POC"])["desc"], "Point of Contact")
        self.assertIsNone(t.query(["poc"]))
        self.assertIsNone(t.query(["ad"]))
        hit = t.query(["AD"])
        self.assertTrue(hit["case"])
        self.assertTrue(hit["auto"])
        self.assertEqual(lookup.make_pin_rule("AD", hit)["flags"], "")

    def test_longer_key_wins(self):
        p = self.write("a.csv", "# highlight: yes\nterm,desc\nED,short\nEDR,long\n")
        rule = lookup.LookupTable(p).highlight_rules()[0]
        self.assertEqual(rule["flags"], "i")  # no `case`: any case, like every other lookup
        self.assertEqual(self.js_matches(rule, "EDR ED edr"), ["EDR", "ED", "edr"])

    def test_any_bounds_style_and_color(self):
        p = self.write("a.csv", "# highlight: any, fill, #A78BFA\nkeyword\nmimi\n")
        rule = lookup.LookupTable(p).highlight_rules()[0]
        self.assertEqual((rule["style"], rule["color"]), ("fill", "#a78bfa"))
        self.assertEqual(self.js_matches(rule, "mimikatz"), ["mimi"])

    def test_domains_hosts_and_ips(self):
        p = self.write("a.csv", "# highlight: on\nhostname,ip,desc\nWKS-01,10.0.1.21,laptop\n")
        rule = lookup.LookupTable(p).highlight_rules()[0]
        self.assertEqual(self.js_matches(rule, "wks-01 PRE-WKS-01 WKS-012 10.0.1.21:443 110.0.1.21 10.0.1.215"),
                         ["wks-01", "10.0.1.21"])
        p = self.write("d.csv", "# highlight: on\ndomain\nfiles.example\n")
        t = lookup.LookupTable(p)
        rule = t.highlight_rules()[0]
        found = self.js_matches(rule, "get a.b.files.example/x then files.example. not files.example.com or myfiles.example")
        self.assertEqual(found, ["a.b.files.example", "files.example"])
        self.assertEqual(t.query(["a.b.files.example"])["matchedKey"], "files.example")

    def test_mixed_case_and_any_case_keys_split_into_two_rules(self):
        p = self.write("a.csv", "# highlight: case\nterm,domain\nPoC,files.example\n")
        rules = lookup.LookupTable(p).highlight_rules()
        self.assertEqual([r["flags"] for r in rules], ["", "i"])

    def test_networks_globs_regexes_are_looked_up_but_not_highlighted(self):
        warnings = []
        p = self.write("a.csv", "# highlight: on\ncidr,glob\n10.0.0.0/8,WKS-*\n")
        t = lookup.LookupTable(p, warn=warnings.append)
        self.assertEqual(t.highlight_rules(), [])
        self.assertEqual(t.highlight_skipped, 2)
        self.assertTrue(any("not highlighted" in w for w in warnings))

    def test_case_directive_without_highlight(self):
        p = self.write("a.csv", "# case: sensitive\n# keys: key\nkey,desc\nPoC,proof\n")
        t = lookup.LookupTable(p)
        self.assertEqual(t.highlight_rules(), [])
        self.assertIsNotNone(t.query(["PoC"]))
        self.assertIsNone(t.query(["POC"]))
        self.assertFalse(t.query(["PoC"])["auto"])

    def test_only_scope_includes_its_own_rule(self):
        p = self.write("a.csv", "# name: Acr\n# only: Other rule\n# highlight: yes\nterm\nAD\n")
        t = lookup.LookupTable(p)
        self.assertIsNotNone(t.query(["AD"], rule_name="Acr"))
        self.assertIsNotNone(t.query(["AD"], rule_name="Other rule"))
        self.assertIsNone(t.query(["AD"], rule_name="Something else"))

    def test_bad_options(self):
        with self.assertRaises(ValueError):
            lookup.LookupTable(self.write("a.csv", "# highlight: sparkle\nterm\nAD\n"))
        with self.assertRaises(ValueError):
            lookup.LookupTable(self.write("b.csv", "# case: maybe\nterm\nAD\n"))
        self.assertEqual(lookup.LookupTable(self.write("c.csv", "# highlight: off\nterm\nAD\n")).highlight_rules(), [])

    def test_controller_sends_and_reloads_generated_rules(self):
        sent = []

        class FakeCDP:
            async def send(self, method, params=None, session=None, timeout=20):
                sent.append((method, params, session))
                return {"result": {"value": True}, "identifier": "sc1"}

        acr = self.write("acr.csv", "# name: Acronyms\n# highlight: case\nterm,desc\nAD,Active Directory\n")
        args = SimpleNamespace(off=False, verbose=False, rules=None, no_ui=False, context=0,
                               no_copy=False, no_match=False, lookup=[str(acr)])
        prism = prism_cdp.Prism(FakeCDP(), args)
        prism.load_lookups(quiet=True)
        boot = json.loads(re.match(r"globalThis.__PRISM_BOOT__ = (.*?);\n", prism.payload()).group(1))
        self.assertEqual([r["name"] for r in boot["autoRules"]], ["Acronyms"])
        self.assertIsNone(boot["rules"])  # never mixed into the editable rules, so Save can't write them out
        prism.sessions["s1"] = {"target": {}, "script": None}
        prism.contexts[("s1", 1)] = "f1"

        async def run():
            # A new row changes the generated rule: every tab re-runs with it
            had, before = bool(prism.lookups), prism.auto_rules()
            acr.write_text(acr.read_text() + "IR,Incident Response\n", encoding="utf-8")
            prism.load_lookups(quiet=True)
            await prism.lookups_changed(had, before)
            self.assertTrue(any(m == "Page.addScriptToEvaluateOnNewDocument" for m, _, _ in sent))
            self.assertTrue(any("IR" in (p or {}).get("expression", "") for _, p, _ in sent))
            # Only a description changed: the rule is the same, so tabs just drop their hover cache
            sent.clear()
            had, before = bool(prism.lookups), prism.auto_rules()
            acr.write_text(acr.read_text().replace("Incident Response", "Incident Handling"), encoding="utf-8")
            prism.load_lookups(quiet=True)
            await prism.lookups_changed(had, before)
            self.assertEqual([p["expression"] for _, p, _ in sent], ["globalThis.prismHL && prismHL._setLookup(true)"])

        asyncio.run(run())


class TestEncodings(unittest.TestCase):
    """Files saved by Excel on Windows (2026-12-01): 0x92 is a curly apostrophe in Windows-1252, not UTF-8."""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)

    def test_windows_1252_lookup(self):
        p = self.d / "people.csv"
        p.write_bytes("user,desc\r\nvpenn,Virginia Penn\u2019s laptop\r\n".encode("cp1252"))
        warnings = []
        t = lookup.LookupTable(p, warn=warnings.append)
        self.assertEqual(t.query(["vpenn"])["desc"], "Virginia Penn\u2019s laptop")
        self.assertEqual(len(warnings), 1)
        self.assertIn("people.csv", warnings[0])
        self.assertIn("0x92", warnings[0])
        self.assertIn("line 2", warnings[0])

    def test_utf16_and_utf8_bom(self):
        for enc in ("utf-16", "utf-8-sig"):
            p = self.d / f"t-{enc}.csv"
            p.write_text("term,desc\nAD,Active Directory \u2014 \u00e9\n", encoding=enc)
            warnings = []
            t = lookup.LookupTable(p, warn=warnings.append)
            self.assertEqual(t.query(["AD"])["desc"], "Active Directory \u2014 \u00e9")
            self.assertEqual(warnings, [])

    def test_windows_1252_rules_file(self):
        p = self.d / "rules.csv"
        p.write_bytes('name,pattern,desc\r\nAD,\\bAD\\b,Jon\u2019s rule\r\n'.encode("cp1252"))
        rules = json.loads(prism_cdp.read_rules(p))["rules"]
        self.assertEqual(rules[0]["desc"], "Jon\u2019s rule")

    def test_excel_padded_directives(self):
        p = self.d / "acr.csv"
        p.write_bytes(b"# name: Acronyms,,\r\n# highlight: word, case,,\r\n# only: Acronyms,Other,\r\nacronym,desc,owner\r\nAD,Active Directory,IT\r\n")
        t = lookup.LookupTable(p)
        self.assertEqual(t.name, "Acronyms")
        self.assertEqual(t.only, {"acronyms", "other"})
        self.assertTrue(t.case_sensitive)
        self.assertEqual(t.highlight_rules()[0]["name"], "Acronyms")

    def test_one_bad_file_does_not_switch_off_the_rest(self):
        good, bad = self.d / "good.csv", self.d / "bad.csv"
        good.write_text("term\nAD\n", encoding="utf-8")
        bad.write_text("nothing,useful\n1,2\n", encoding="utf-8")
        warnings = []
        eng = lookup.LookupEngine([str(self.d)])
        eng.load(warn=warnings.append)
        self.assertEqual([t.path.name for t in eng.tables], ["good.csv"])
        self.assertTrue(eng.lookup("AD"))
        self.assertEqual(len(eng.errors), 1)
        self.assertRegex(eng.errors[0], r"^bad\.csv: .*\(skipped\)$")
        self.assertEqual(warnings, eng.errors)
        # Fixing the file brings it in on the next load
        bad.write_text("term,desc\nIR,Incident Response\n", encoding="utf-8")
        eng.load()
        self.assertEqual(eng.errors, [])
        self.assertTrue(eng.lookup("IR"))

    def test_a_table_that_breaks_keeps_its_last_good_version(self):
        p = self.d / "acr.csv"
        p.write_text("term,desc\nAD,Active Directory\n", encoding="utf-8")
        eng = lookup.LookupEngine([str(p)])
        eng.load()
        p.write_text("# highlight: sparkle\nterm\nAD\n", encoding="utf-8")  # a typo while editing
        eng.load()
        self.assertIn("still using the last version", eng.errors[0])
        self.assertEqual(eng.lookup("AD")[0]["desc"], "Active Directory")

    def test_a_missing_path_is_still_an_error(self):
        with self.assertRaises(OSError):
            lookup.LookupEngine([str(self.d / "nope.csv")]).load()


class TestCardLinks(unittest.TestCase):
    """[text](url) and bare URLs in notes become links on the hover card (2026-12-01)."""

    def rich(self, text):
        src = (ROOT / "engine.js").read_text(encoding="utf-8")
        m = re.search(r"  const esc = .*?\n  function rich\(text\) \{.*?\n  \}\n", src, re.S)
        self.assertIsNotNone(m, "rich() not found in engine.js")
        res = run_js("(() => {" + m.group(0) + f"console.log(rich({json.dumps(text)})); }})()")
        if res is None:
            self.skipTest("no JavaScript runtime (node or jsc)")
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout.strip()

    def test_markdown_and_bare_links(self):
        out = self.rich("See [NY Fed](https://www.newyorkfed.org/x) or https://wiki.example/a?b=1&c=2.")
        self.assertIn('<a href="https://www.newyorkfed.org/x"', out)
        self.assertIn(">NY Fed</a>", out)
        self.assertIn('href="https://wiki.example/a?b=1&amp;c=2"', out)
        self.assertTrue(out.endswith("</a>."))  # the sentence's full stop stays outside the link

    def test_parentheses(self):
        out = self.rich("[Wiki](https://en.wikipedia.org/wiki/Foo_(bar)) (see https://x.example/y)")
        self.assertIn('href="https://en.wikipedia.org/wiki/Foo_(bar)"', out)
        self.assertIn('href="https://x.example/y"', out)
        self.assertTrue(out.endswith("</a>)"))

    def test_unsafe_links_stay_text(self):
        out = self.rich('[a](javascript:alert(1)) [b](data:text/html,x) <img src=x onerror=alert(1)>')
        self.assertNotIn("<a ", out)
        self.assertNotIn("<img", out)
        out = self.rich('[x](https://a.example/"onmouseover=alert(1))')
        self.assertIn('href="https://a.example/%22onmouseover=alert(1)"', out)


class TestVSCode(unittest.TestCase):
    """--vscode: find VS Code, launch it with a port, and pick it up again later (2026-12-02)."""

    def test_find_browser_kinds(self):
        for choice in ("vscode", "code", "VS Code", "/Applications/Visual Studio Code.app/Contents/MacOS/Code",
                       "/usr/share/code/code", "Code - Insiders.exe", "/x/Electron"):
            self.assertEqual(prism_cdp.find_browser(choice)[1], "vscode", choice)
        for choice, kind in (("codex", "chrome"), ("edge", "edge"), ("/opt/google/chrome/chrome", "chrome"),
                             ("/usr/bin/microsoft-edge", "edge")):
            self.assertEqual(prism_cdp.find_browser(choice)[1], kind, choice)

    def test_mac_reads_the_executable_name_from_the_app(self):
        import plistlib
        from unittest import mock
        home = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, home)
        contents = home / "Applications" / "Visual Studio Code.app" / "Contents"
        contents.mkdir(parents=True)
        with open(contents / "Info.plist", "wb") as f:
            plistlib.dump({"CFBundleExecutable": "Code"}, f)
        with mock.patch.object(prism_cdp, "IS_WIN", False), mock.patch.object(prism_cdp.sys, "platform", "darwin"), \
                mock.patch.object(prism_cdp.Path, "home", return_value=home):
            paths = prism_cdp.vscode_paths()
        self.assertIn(str(contents / "MacOS" / "Code"), paths)
        self.assertIn(str(contents / "MacOS" / "Electron"), paths)  # VS Code before 1.110

    def test_windows_paths(self):
        from unittest import mock
        env = {"LOCALAPPDATA": r"C:\Users\g\AppData\Local", "ProgramFiles": r"C:\Program Files"}
        with mock.patch.object(prism_cdp, "IS_WIN", True), mock.patch.dict(prism_cdp.os.environ, env, clear=True):
            paths = prism_cdp.vscode_paths()
        self.assertEqual(Path(paths[0]).parts[-3:], ("Programs", "Microsoft VS Code", "Code.exe"))
        self.assertTrue(any(p.endswith("Code - Insiders.exe") for p in paths))

    def test_starts_prism_in_a_context_that_came_up_without_it(self):
        from unittest import mock
        sent, answer = [], {"value": "missing"}

        class FakeCDP:
            async def send(self, method, params=None, session=None, timeout=20):
                sent.append((method, params))
                return {"result": dict(answer)}

        args = SimpleNamespace(off=False, verbose=False, rules=None, no_ui=False, context=0, no_copy=False,
                               no_match=False, lookup=[])
        prism = prism_cdp.Prism(FakeCDP(), args)

        async def run(value):
            sent.clear(); answer["value"] = value
            prism.contexts[("s1", 7)] = "f1"
            with mock.patch.object(prism_cdp.asyncio, "sleep", return_value=None) as _:
                async def nosleep(*_a, **_k): return None
                _.side_effect = nosleep
                await prism.ensure_engine("s1", 7)
            return sent

        calls = asyncio.run(run("missing"))
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][1]["expression"], prism_cdp.HEALTH_CHECK)
        self.assertIn("globalThis.__PRISM_START__", calls[1][1]["expression"])  # the engine, started there
        self.assertEqual(len(asyncio.run(run("ok"))), 1)    # an engine already ran (or was removed with its x)
        self.assertEqual(len(asyncio.run(run("skip"))), 1)  # not a page Prism covers

    def test_watchdog_restarts_only_frames_that_lost_prism(self):
        sent = []

        class FakeCDP:
            async def send(self, method, params=None, session=None, timeout=20):
                sent.append((session, params.get("contextId"), params["expression"]))
                if params["expression"] == prism_cdp.HEALTH_CHECK:
                    return {"result": {"value": {1: "ok", 2: "missing", 3: "skip"}[params["contextId"]]}}
                return {"result": {}}

        args = SimpleNamespace(off=False, verbose=False, rules=None, no_ui=False, context=0, no_copy=False,
                               no_match=False, lookup=[])
        prism = prism_cdp.Prism(FakeCDP(), args)
        prism.contexts = {("s1", 1): "f1", ("s1", 2): "f2", ("s2", 3): "f3"}
        asyncio.run(prism.watchdog())
        restarted = [(sid, cid) for sid, cid, expr in sent if "__PRISM_START__" in expr]
        self.assertEqual(restarted, [("s1", 2)])

    def test_health_check(self):
        cases = {
            "running": ("globalThis.prismHL = {};", "ok"),
            "removed with its x": ("globalThis.__PRISM_REMOVED__ = true;", "ok"),
            "still starting": ("globalThis.__PRISM_STARTING__ = Date.now();", "ok"),
            "lost it": ("globalThis.__PRISM_STARTING__ = Date.now() - 60000;", "missing"),
        }
        for name, (setup, want) in cases.items():
            script = ("const location = { protocol: 'vscode-webview:' };" + setup
                      + f"console.log({prism_cdp.HEALTH_CHECK});")
            res = run_js("(() => {" + script + "})()")
            if res is None:
                self.skipTest("no JavaScript runtime (node or jsc)")
            self.assertEqual(res.stdout.strip(), want, name)
        res = run_js("(() => { const location = { protocol: 'chrome:' }; console.log(" + prism_cdp.HEALTH_CHECK + "); })()")
        self.assertEqual(res.stdout.strip(), "skip")

    def test_is_vscode(self):
        ua = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Code/1.107.0 "
              "Chrome/138.0.7204.251 Electron/37.7.0 Safari/537.36")
        self.assertTrue(prism_cdp.is_vscode({"User-Agent": ua}))
        self.assertTrue(prism_cdp.is_vscode({"User-Agent": ua.replace("Code/", "Code - Insiders/")}))
        self.assertFalse(prism_cdp.is_vscode({"User-Agent": "Mozilla/5.0 ... Chrome/138.0 Safari/537.36 Edg/138.0"}))
        self.assertFalse(prism_cdp.is_vscode(None))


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
        auto_rules = lookup.LookupTable(ROOT / "examples" / "acronyms.csv").highlight_rules()
        safe = [(r["pattern"], r["flags"]) for r in starter_rules + case_rules + auto_rules]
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
