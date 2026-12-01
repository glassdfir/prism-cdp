"""Multi-type local lookup engine for Prism CDP.

Loads one or more CSV/TSV lookup tables (files or folders) and indexes them by key type—CIDR subnets,
IP addresses, domain suffixes, hostnames, users, hashes, path/registry prefixes, globs, regexes, or
generic exact keys. Standard library only; makes no network requests.
"""
import codecs
import csv
import fnmatch
import io
import ipaddress
import os
import re
from pathlib import Path
from urllib.parse import urlparse

STYLES = ("fill", "underline", "box", "text")
LOOKUP_FILES = ("*.csv", "*.tsv")

META_COLUMNS = {
    "name": "name", "title": "name", "label": "name",
    "color": "color", "colour": "color",
    "style": "style",
    "desc": "desc", "description": "desc", "notes": "desc", "note": "desc",
}

# Normalized header name -> (matcher_type, key_kind).
# Multiple key columns in one CSV (e.g. hostname, ip, user in an asset export) are all indexed.
KEY_TYPE_ALIASES = {
    "cidr": ("cidr", "cidr"), "subnet": ("cidr", "cidr"), "network": ("cidr", "cidr"),
    "net": ("cidr", "cidr"), "range": ("cidr", "cidr"), "ip_range": ("cidr", "cidr"),
    "ip": ("ip", "ip"), "ip_address": ("ip", "ip"), "ipaddress": ("ip", "ip"),
    "ipv4": ("ip", "ip"), "ipv6": ("ip", "ip"), "address": ("ip", "ip"),
    "domain": ("domain", "domain"), "fqdn": ("domain", "domain"),
    "suffix": ("domain", "domain"), "dns": ("domain", "domain"), "tld": ("domain", "domain"),
    "host": ("exact", "host"), "hostname": ("exact", "host"), "computer": ("exact", "host"),
    "asset": ("exact", "host"), "device": ("exact", "host"), "endpoint": ("exact", "host"),
    "machine": ("exact", "host"), "server": ("exact", "host"),
    "user": ("exact", "user"), "username": ("exact", "user"), "account": ("exact", "user"),
    "samaccountname": ("exact", "user"), "upn": ("exact", "user"),
    "email": ("exact", "user"), "mail": ("exact", "user"),
    "hash": ("exact", "hash"), "sha256": ("exact", "hash"), "sha_256": ("exact", "hash"),
    "sha1": ("exact", "hash"), "sha_1": ("exact", "hash"), "md5": ("exact", "hash"),
    "imphash": ("exact", "hash"), "file_hash": ("exact", "hash"), "filehash": ("exact", "hash"),
    "prefix": ("prefix", "prefix"), "path": ("prefix", "prefix"),
    "file_path": ("prefix", "prefix"), "filepath": ("prefix", "prefix"),
    "regkey": ("prefix", "prefix"), "registry": ("prefix", "prefix"),
    "url_prefix": ("prefix", "prefix"),
    "glob": ("glob", "glob"), "wildcard": ("glob", "glob"),
    "regex": ("regex", "regex"), "pattern": ("regex", "regex"), "regexp": ("regex", "regex"),
    "sid": ("exact", "exact"), "mitre": ("exact", "exact"), "technique": ("exact", "exact"),
    "event_id": ("exact", "exact"), "eventid": ("exact", "exact"), "port": ("exact", "exact"),
    "asn": ("exact", "exact"), "cve": ("exact", "exact"), "key": ("exact", "exact"),
    "value": ("exact", "exact"), "indicator": ("exact", "exact"), "ioc": ("exact", "exact"),
    "id": ("exact", "exact"),
    "acronym": ("exact", "exact"), "abbreviation": ("exact", "exact"), "abbrev": ("exact", "exact"),
    "term": ("exact", "exact"), "keyword": ("exact", "exact"), "phrase": ("exact", "exact"),
}

# Headers that often hold something else in an export (a row ID, a street address, a rules file's
# patterns). They're lookup keys only when named in `# keys:` or `--lookup file.csv:col` -- except
# `address`, which becomes an IP key when most of its values really are IP addresses.
EXPLICIT_ONLY = {"id", "key", "value", "pattern"}
SNIFFED = {"address"}

VALID_TYPES = {"cidr", "ip", "domain", "exact", "host", "user", "hash", "prefix", "glob", "regex"}

# Lower rank wins when ordering matches from multiple lookup tables.
KIND_RANK = {
    "ip": 0, "host": 0, "user": 0, "hash": 0, "exact": 0,
    "cidr": 1, "domain": 1,
    "prefix": 2,
    "glob": 3, "regex": 3,
}

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9a-f]{128}$")
_URL_RE = re.compile(r"^(?:https?|ftp)://", re.I)
# "# Finance, HR subnets" between rows is a note even though it has commas; "#ef5b5b,10.0.1.0/24" is data
_COMMENT_RE = re.compile(r"^\s*#(?:\s|#|$)")
# `# highlight:` options. A table with this directive also becomes a rule of its own, built from its keys.
HIGHLIGHT_ON = {"yes", "on", "true", "1"}
HIGHLIGHT_OFF = {"no", "off", "false", "0", "none"}
# Kinds whose values are written into a generated rule. Networks, globs and regexes describe many values, not one.
LITERAL_KINDS = {"exact", "host", "user", "hash", "ip", "domain", "prefix"}
# Kinds that `case` makes case-sensitive. Domains, hosts, users, hashes and IPs never depend on case.
CASED_KINDS = {"exact", "prefix", "glob", "regex"}
MAX_HIGHLIGHT_VALUES = 20000
# A path or URL prefix ends at one of these, so "https://x.com/login" covers "https://x.com/login?id=1"
PREFIX_SEPS = "\\/:?#"


def read_text(path, warn=None):
    """A CSV, TSV or rules file as text, in whatever encoding Excel or Notepad saved it: UTF-8 (with or without a
    byte-order mark), UTF-16 (Excel's "Unicode Text"), or Windows-1252 (Excel's plain "CSV" on Windows, where curly
    quotes and dashes are single bytes like 0x92 that aren't valid UTF-8)."""
    p = Path(path)
    raw = p.read_bytes()
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        line = raw.count(b"\n", 0, e.start) + 1
        try:
            text, enc = raw.decode("cp1252"), "Windows-1252"
        except UnicodeDecodeError:
            text, enc = raw.decode("latin-1"), "Latin-1"
        if warn:
            char = raw[e.start:e.start + 1].decode("cp1252" if enc == "Windows-1252" else "latin-1")
            warn(f"{p.name}: not UTF-8 (byte 0x{raw[e.start]:02x}, {char!r}, on line {line}), read as {enc}. "
                 f"Save it as \"CSV UTF-8\" in Excel to silence this.")
        return text


def _norm_header(h):
    return re.sub(r"[\s-]+", "_", h.strip().lower())


def _type_pair(name):
    """Map an explicit type name (e.g. from # type: or col=type) to (matcher_type, key_kind)."""
    t = _norm_header(name)
    if t in ("host", "user", "hash"):
        return ("exact", t)
    if t in ("cidr", "ip", "domain", "exact", "prefix", "glob", "regex"):
        return (t, t)
    return KEY_TYPE_ALIASES.get(t)


def defang(text):
    """Turn common DFIR defanged forms ([.], (.), [:], hxxp) back into standard characters."""
    s = text.strip()
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = s.replace("[:]", ":").replace("(:)", ":")
    s = re.sub(r"^hxxp(s?)(://)", r"http\1\2", s, flags=re.I)
    s = re.sub(r"^fxp(://)", r"ftp\1", s, flags=re.I)
    return s


def _url_host(s):
    """The hostname of a URL, or None. urlparse raises ValueError on a malformed bracket host ("http://evil[.com/a")."""
    try:
        return urlparse(s).hostname
    except ValueError:
        return None


def _js_escape(s):
    """Escape a literal for a JavaScript RegExp. re.escape also escapes "-", spaces and other characters, which a
    pattern with the u flag rejects as invalid escapes."""
    return re.sub(r"[.*+?^${}()|[\]\\/]", r"\\\g<0>", s)


def extract_ip(text):
    """Parse an IPv4 or IPv6 address from bare text, defanged text, ip:port, [ipv6]:port, or a URL."""
    s = defang(text).strip("\"'<>()")
    if not s:
        return None
    if _URL_RE.match(s):
        host = _url_host(s)
        if not host:
            return None
        s = host
    else:
        # [2001:db8::1]:443 or [10.0.1.21]
        if s.startswith("["):
            end = s.find("]")
            if end > 1:
                s = s[1:end]
        # 10.0.1.21:443 (single colon + numeric port; leave IPv6 untouched)
        if s.count(":") == 1:
            host, port = s.rsplit(":", 1)
            if port.isdigit():
                s = host
    s = s.split("%", 1)[0]
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def extract_domain(text):
    """Normalize a domain or extract the hostname from a URL. Returns None for IPs or invalid domains."""
    s = defang(text).strip("\"'<>()[]")
    if not s:
        return None
    if _URL_RE.match(s):
        host = _url_host(s)
        if not host:
            return None
        s = host
    elif "/" in s:
        return None
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        if port.isdigit():
            s = host
    s = s.lstrip("*.").rstrip(".").lower()
    if not s or not _DOMAIN_RE.match(s):
        return None
    try:
        ipaddress.ip_address(s)
        return None  # pure IPv4, not a domain
    except ValueError:
        return s


def extract_host_candidates(text):
    """Candidate hostnames (exact lowercase, URL host, and short hostname before first dot)."""
    s = defang(text).strip("\"'<>()[]")
    if not s:
        return []
    if _URL_RE.match(s):
        s = _url_host(s) or ""
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        if port.isdigit():
            s = host
    s = s.rstrip(".").lower()
    if not s:
        return []
    out = [s]
    if "." in s and not extract_ip(s):
        short = s.split(".", 1)[0]
        if short and short != s:
            out.append(short)
    return out


def extract_user_candidates(text):
    """Candidate usernames: full string, plus short name stripped of DOMAIN\\ or @domain."""
    s = text.strip().strip("\"'<>()[]").lower()
    if not s:
        return []
    out = [s]
    if "\\" in s:
        tail = s.rsplit("\\", 1)[1]
        if tail and tail not in out:
            out.append(tail)
    if "@" in s:
        head = s.split("@", 1)[0]
        if head and head not in out:
            out.append(head)
    return out


def extract_hash(text):
    s = text.strip().strip("\"'<>()[]").lower()
    return s if _HASH_RE.match(s) else None


def _parse_key_directives(spec_str):
    """Parse 'col1, col2=domain' into [(col_lower, explicit_type_or_None), ...]."""
    out = []
    for part in spec_str.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            col, typ = part.split("=", 1)
            pair = _type_pair(typ)
            if not pair:
                raise ValueError(f"unknown lookup type {typ.strip()!r} (expected one of: {', '.join(sorted(VALID_TYPES))})")
            out.append((col.strip().lower(), pair))
        else:
            out.append((part.lower(), None))
    return out


def split_spec_keys(spec):
    """Split optional ':col1,col2' suffix from a --lookup spec without breaking Windows drive letters."""
    expanded = os.path.expanduser(spec)
    if Path(expanded).exists():
        return Path(expanded), None
    m = re.match(r"^(.+\.(?:csv|tsv)):([^\\/]+)$", expanded, flags=re.I)
    if m:
        return Path(m.group(1)), _parse_key_directives(m.group(2))
    return Path(expanded), None


def _parse_directives(lines):
    """Read optional '# key: value' directives from leading comment lines."""
    directives = {}
    for line in lines:
        body = line.lstrip()[1:].strip()
        m = re.match(r"^(keys|type|only|name|highlight|case)\s*:\s*(.+)$", body, flags=re.I)
        if m:
            # Excel pads every row to the header's width, so "# name: Acronyms" comes back as "# name: Acronyms,,"
            directives[m.group(1).lower()] = m.group(2).strip().rstrip(",\t ").strip()
    return directives


def _parse_highlight(spec):
    """'# highlight: word, case, underline, #a78bfa' -> {"bounds", "case", "style", "color"}, or None for 'no'."""
    out = {"bounds": "word", "case": False, "style": "underline", "color": ""}
    tokens = [t for t in re.split(r"[\s,]+", spec.strip().lower()) if t]
    if not tokens or tokens == ["no"] or set(tokens) <= HIGHLIGHT_OFF:
        return None
    for t in tokens:
        if t in HIGHLIGHT_ON:
            continue
        if t in ("word", "words", "whole"):
            out["bounds"] = "word"
        elif t in ("any", "anywhere", "substring"):
            out["bounds"] = "any"
        elif t in ("case", "cased", "case-sensitive", "sensitive", "exact-case"):
            out["case"] = True
        elif t in ("nocase", "ignorecase", "insensitive", "any-case"):
            out["case"] = False
        elif t in STYLES:
            out["style"] = t
        elif re.fullmatch(r"#[0-9a-f]{6}", t):
            out["color"] = t
        else:
            raise ValueError(f"unknown # highlight: option {t!r} (use word or any, case, a style "
                             f"({', '.join(STYLES)}) and a #rrggbb color)")
    return out


def _case_directive(spec):
    t = spec.strip().lower()
    if t in ("sensitive", "case-sensitive", "yes", "on", "true", "exact"):
        return True
    if t in ("insensitive", "case-insensitive", "ignore", "no", "off", "false"):
        return False
    raise ValueError(f"unknown # case: {spec.strip()!r} (use sensitive or insensitive)")


def _alternation(values):
    """Escaped literals, longest first so a longer key wins over one it starts with (EDR before ED)."""
    return "|".join(_js_escape(v) for v in sorted(set(values), key=lambda v: (-len(v), v)))


class LookupTable:
    """One indexed CSV/TSV lookup file supporting one or more key columns and matcher types."""

    def __init__(self, path, explicit_keys=None, warn=None):
        self.path = Path(path)
        self.name = self.path.stem
        self.only = None  # optional set of lowercased rule names
        self.key_specs = []  # [(col_name, matcher_type, key_kind), ...]
        self.count = 0
        self.case_sensitive = False  # `# case: sensitive`, or `case` in `# highlight:`: generic keys, prefixes, globs, regexes
        self.highlight = None  # `# highlight:` options: the table also becomes a rule built from its keys
        self.highlight_skipped = 0  # networks, globs and regexes a generated rule can't spell out
        self._literals = []  # [(key_kind, value), ...] for the generated rule

        # Indexes
        self._cidrs = {4: {}, 6: {}}  # version -> {plen: {net_int: (entry, cidr_str, col)}}
        self._cidr_plens = {4: [], 6: []}  # sorted descending [(plen, mask), ...]
        self._ips = {4: {}, 6: {}}  # version -> {ip_int: (entry, ip_str, col)}
        self._domains = {}  # domain_lower -> (entry, domain_str, col)
        self._exact = {}  # key_kind -> {val_lower: (entry, raw_key, col)}
        self._prefixes = []  # [(prefix_lower, raw_key, entry, col), ...] sorted longest-first
        self._globs = []  # [(compiled_re, literal_len, raw_key, entry, col), ...]
        self._regexes = []  # [(compiled_re, raw_key, entry, col), ...]

        self._load(explicit_keys, warn)

    def _load(self, explicit_keys, warn):
        p = self.path
        delim = "\t" if p.suffix.lower() == ".tsv" else ","
        leading_comments = []
        header = None
        rows = []

        with io.StringIO(read_text(p, warn), newline="") as f:
            reader = csv.reader(f, delimiter=delim)
            for row in reader:
                if not any(c.strip() for c in row):
                    continue
                if row[0].lstrip().startswith("#"):
                    if header is None or _COMMENT_RE.match(row[0]):
                        # The CSV reader split the line at its commas: put them back, or "# keys: hostname, ip"
                        # would lose everything after "hostname"
                        leading_comments.append(delim.join(row))
                        continue
                    if not any(c.strip() for c in row[1:]):
                        continue  # a note between rows; a row like "#ef5b5b,10.0.1.0/24,..." is data
                if header is None:
                    header = [h.strip() for h in row]
                    continue
                rows.append((reader.line_num, row))

        if header is None:
            raise ValueError(f"{p.name}: empty lookup file (no header row)")

        directives = _parse_directives(leading_comments)
        if "name" in directives:
            self.name = directives["name"]
        if "only" in directives:
            self.only = {x.strip().lower() for x in directives["only"].split(",") if x.strip()}
        if "highlight" in directives:
            self.highlight = _parse_highlight(directives["highlight"])
            if self.highlight:
                self.case_sensitive = self.highlight["case"]
        if "case" in directives:
            self.case_sensitive = _case_directive(directives["case"])
            if self.highlight:
                self.highlight["case"] = self.case_sensitive
        if self.highlight and self.only is not None:
            self.only.add(self.name.strip().lower())  # its own rule's hits always get its rows

        override_type = None
        if "type" in directives:
            override_type = _type_pair(directives["type"])
            if not override_type:
                raise ValueError(f"{p.name}: unknown # type: {directives['type']!r}")

        req_keys = explicit_keys
        if req_keys is None and "keys" in directives:
            req_keys = _parse_key_directives(directives["keys"])

        header_by_lower = {h.lower(): h for h in header if h}
        if req_keys is not None:
            for col_l, pair in req_keys:
                col = header_by_lower.get(col_l)
                if not col:
                    raise ValueError(f"{p.name}: key column {col_l!r} not found in header ({', '.join(header)})")
                if pair is None:
                    pair = override_type or KEY_TYPE_ALIASES.get(_norm_header(col), ("exact", "exact"))
                self.key_specs.append((col, pair[0], pair[1]))
        else:
            for h in header:
                if not h or META_COLUMNS.get(h.lower()):
                    continue
                n = _norm_header(h)
                if n in EXPLICIT_ONLY:
                    continue
                if n in SNIFFED and not self._mostly_ips(header.index(h), rows):
                    continue
                pair = KEY_TYPE_ALIASES.get(n)
                if pair:
                    if override_type:
                        pair = override_type
                    self.key_specs.append((h, pair[0], pair[1]))

        if not self.key_specs:
            raise ValueError(
                f"{p.name}: no recognized key column in header ({', '.join(header)}). "
                f"Use a standard column (cidr, ip, domain, hostname, user, hash, path, glob, regex) "
                f"or add `# keys: <column>` above the header (needed for id, key, value and pattern columns)."
            )

        key_col_names = {col for col, _, _ in self.key_specs}

        for row_idx, (line_num, row) in enumerate(rows):
            meta, extra, key_vals = {}, {}, {}
            for h, v in zip(header, row):
                v = v.strip()
                if not h:
                    continue
                mk = META_COLUMNS.get(h.lower())
                if h in key_col_names:
                    # Checked first: "# keys: name" makes a name/title/label column the key; it's still the entry's name
                    key_vals[h] = v
                    if mk and mk not in meta:
                        meta[mk] = v
                elif mk and mk not in meta:
                    meta[mk] = v
                elif v:
                    extra[h] = v

            if not any(key_vals.values()):
                continue

            color = meta.get("color", "")
            if color and not re.fullmatch(r"#[0-9a-fA-F]{6}", color):
                color = ""
            style = meta.get("style", "")
            if style not in STYLES:
                style = ""

            first_key = next((key_vals[col] for col, _, _ in self.key_specs if key_vals.get(col)), "")
            entry = {
                "_row": row_idx,
                "name": meta.get("name") or first_key,
                "color": color.lower() if color else "",
                "style": style,
                "desc": meta.get("desc", ""),
                "extra": extra,
                "_keys": {col: val for col, val in key_vals.items() if val},
            }

            indexed_any = False
            for col, mtype, kind in self.key_specs:
                raw_val = key_vals.get(col, "")
                if not raw_val:
                    continue
                if self._index_value(mtype, kind, col, raw_val, entry, line_num, warn):
                    indexed_any = True
            if indexed_any:
                self.count += 1

        # Precompute descending (plen, mask) tables for fast CIDR longest-prefix lookup
        for ver, bits in ((4, 32), (6, 128)):
            plens = sorted(self._cidrs[ver].keys(), reverse=True)
            full_mask = (1 << bits) - 1
            self._cidr_plens[ver] = [
                (plen, (full_mask ^ ((1 << (bits - plen)) - 1)) if plen else 0)
                for plen in plens
            ]

        self._prefixes.sort(key=lambda x: len(x[0]), reverse=True)
        self._globs.sort(key=lambda x: x[1], reverse=True)
        if self.highlight and warn:
            if self.highlight_skipped:
                warn(f"{p.name}: {self.highlight_skipped} network, glob or regex key"
                     f"{'s' if self.highlight_skipped != 1 else ''} can't be spelled out in a rule, so "
                     f"{'they are' if self.highlight_skipped != 1 else 'it is'} looked up but not highlighted")
            if len(set(self._literals)) > MAX_HIGHLIGHT_VALUES:
                warn(f"{p.name}: only the first {MAX_HIGHLIGHT_VALUES} keys are highlighted")

    @staticmethod
    def _mostly_ips(i, rows):
        """True if at least 80% of a column's non-empty values are IP addresses or networks."""
        vals = [r[i].strip() for _, r in rows if i < len(r) and r[i].strip()]
        if not vals:
            return False
        def ok(v):
            try:
                ipaddress.ip_network(defang(v), strict=False)
                return True
            except ValueError:
                return extract_ip(v) is not None
        return sum(ok(v) for v in vals) >= 0.8 * len(vals)

    def _index_value(self, mtype, kind, col, raw_val, entry, line_num, warn):
        if mtype == "cidr" or (mtype == "ip" and "/" in raw_val):
            try:
                net = ipaddress.ip_network(defang(raw_val), strict=False)
            except ValueError:
                if warn:
                    warn(f"{self.path.name} line {line_num}: {raw_val!r} isn't a network; skipped")
                return False
            self._cidrs[net.version].setdefault(net.prefixlen, {})[int(net.network_address)] = (entry, str(net), col)
            self.highlight_skipped += 1
            return True

        if mtype == "ip":
            ip = extract_ip(raw_val)
            if ip is None:
                if warn:
                    warn(f"{self.path.name} line {line_num}: {raw_val!r} isn't an IP address; skipped")
                return False
            self._ips[ip.version][int(ip)] = (entry, str(ip), col)
            self._literals.append(("ip", raw_val.strip()))
            return True

        if mtype == "domain":
            dom = defang(raw_val).strip().lstrip("*.").rstrip(".").lower()
            if not dom or " " in dom:
                if warn:
                    warn(f"{self.path.name} line {line_num}: {raw_val!r} isn't a domain; skipped")
                return False
            self._domains[dom] = (entry, raw_val.strip(), col)
            self._literals.append(("domain", dom))
            return True

        if mtype == "exact":
            val = raw_val.strip() if self._cased(kind) else raw_val.strip().lower()
            if kind == "hash" and not _HASH_RE.match(val):
                if warn:
                    warn(f"{self.path.name} line {line_num}: {raw_val!r} doesn't look like a hex hash; skipped")
                return False
            self._exact.setdefault(kind, {})[val] = (entry, raw_val.strip(), col)
            self._literals.append((kind, raw_val.strip()))
            return True

        if mtype == "prefix":
            pref = raw_val.strip()
            self._prefixes.append((pref if self._cased("prefix") else pref.lower(), pref, entry, col))
            self._literals.append(("prefix", pref))
            return True

        if mtype == "glob":
            pat = raw_val.strip()
            lit_len = len(re.sub(r"[*?\[\]]", "", pat))
            self._globs.append((re.compile(fnmatch.translate(pat), 0 if self._cased("glob") else re.I), lit_len, pat, entry, col))
            self.highlight_skipped += 1
            return True

        if mtype == "regex":
            try:
                rx = re.compile(raw_val, 0 if self._cased("regex") else re.I)
            except re.error as e:
                if warn:
                    warn(f"{self.path.name} line {line_num}: invalid regex {raw_val!r} ({e}); skipped")
                return False
            self._regexes.append((rx, raw_val, entry, col))
            self.highlight_skipped += 1
            return True

        return False

    def _cased(self, kind):
        return self.case_sensitive and kind in CASED_KINDS

    def highlight_rules(self):
        """The rules `# highlight:` asks for: one pattern matching every key in the table, so the list of keys is the
        only thing to maintain. Keys that depend on case go in a rule without the i flag; the rest, in one with it."""
        if not self.highlight or not self._literals:
            return []
        hl, word = self.highlight, self.highlight["bounds"] == "word"
        groups = {}  # flags -> {"plain": {(lead, trail): [values]}, "domain": [values]}
        seen = set()
        for kind, val in self._literals:
            if not val or (kind, val) in seen:
                continue
            seen.add((kind, val))
            if len(seen) > MAX_HIGHLIGHT_VALUES:
                break
            flags = "" if self._cased(kind) else "i"
            g = groups.setdefault(flags, {"plain": {}, "domain": []})
            if kind == "domain" and word:
                g["domain"].append(val)
                continue
            lead = trail = ""
            if word:
                # Generic keys (acronyms, IDs) end at a hyphen, so "AD-joined" still shows AD; a hostname, user or
                # hash doesn't, so WKS-01 isn't found inside PRE-WKS-01
                wc = r"\w" if kind in ("exact", "prefix", "ip") else r"[\w-]"
                if re.match(r"\w", val[0]):
                    lead = r"(?<!" + (r"[\w.]" if kind == "ip" else wc) + r")"
                if re.match(r"\w", val[-1]) and kind != "prefix":  # a prefix runs on into the rest of the path
                    trail = r"(?!" + wc + r")" if kind != "ip" else r"(?![\w]|\.\d)"
            g["plain"].setdefault((lead, trail), []).append(val)
        rules = []
        for flags in sorted(groups, key=lambda f: f != ""):  # the case-sensitive rule first
            g, parts = groups[flags], []
            for (lead, trail), vals in sorted(groups[flags]["plain"].items()):
                parts.append(f"{lead}(?:{_alternation(vals)}){trail}")
            if g["domain"]:
                # The whole hostname, subdomains included, so the hover finds its longest-suffix row
                parts.append(r"(?<![\w.-])(?:[\w-]+\.)*(?:" + _alternation(g["domain"]) + r")(?![\w-]|\.[\w-])")
            if not parts:
                continue
            rule = {"name": self.name, "pattern": parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")",
                    "flags": flags, "style": hl["style"], "desc": "", "on": True}
            if hl["color"]:
                rule["color"] = hl["color"]
            rules.append(rule)
        return rules

    def _build_hit(self, entry, kind, matched_key, matched_col, cand_raw, detail_score):
        extra = {}
        # Surface sibling key columns from multi-column tables (e.g. hostname + user when matched on ip)
        for kcol, kval in entry["_keys"].items():
            if kcol != matched_col and kval != entry["name"]:
                extra[kcol] = kval
        extra.update(entry["extra"])
        return {
            "source": self.name,
            "file": self.path.name,
            "kind": kind,
            "matchedKey": matched_key,
            "matchedValue": cand_raw,
            "name": entry["name"],
            "color": entry["color"],
            "style": entry["style"],
            "desc": entry["desc"],
            "extra": extra,
            "case": self._cased(kind),  # pin it without the i flag
            "auto": bool(self.highlight),  # the table already highlights it: nothing to pin
            "_rank": (KIND_RANK.get(kind, 9), -detail_score),
        }

    def query(self, candidates, rule_name=None):
        """Return the most specific match in this table across candidates, or None."""
        if self.only is not None:
            if (rule_name or "").strip().lower() not in self.only:
                return None

        best = None

        def consider(hit):
            nonlocal best
            if best is None or hit["_rank"] < best["_rank"]:
                best = hit

        has_ip_or_cidr = bool(self._ips[4] or self._ips[6] or self._cidr_plens[4] or self._cidr_plens[6])

        for cand in candidates:
            # 1. IP exact + CIDR longest-prefix
            if has_ip_or_cidr:
                ip = extract_ip(cand)
                if ip is not None:
                    ip_int = int(ip)
                    exact_ip = self._ips[ip.version].get(ip_int)
                    if exact_ip:
                        entry, ip_str, col = exact_ip
                        consider(self._build_hit(entry, "ip", ip_str, col, cand, 128))
                    for plen, mask in self._cidr_plens[ip.version]:
                        hit = self._cidrs[ip.version][plen].get(ip_int & mask)
                        if hit:
                            entry, net_str, col = hit
                            consider(self._build_hit(entry, "cidr", net_str, col, cand, plen))
                            break  # descending prefixlen: first match is most specific

            # 2. Exact indexes by kind
            if self._exact:
                if "hash" in self._exact:
                    h = extract_hash(cand)
                    if h and h in self._exact["hash"]:
                        entry, raw_k, col = self._exact["hash"][h]
                        consider(self._build_hit(entry, "hash", raw_k, col, cand, len(h)))
                if "host" in self._exact:
                    for i, hc in enumerate(extract_host_candidates(cand)):
                        if hc in self._exact["host"]:
                            entry, raw_k, col = self._exact["host"][hc]
                            consider(self._build_hit(entry, "host", raw_k, col, cand, len(hc) + (100 if i == 0 else 0)))
                            break
                if "user" in self._exact:
                    for i, uc in enumerate(extract_user_candidates(cand)):
                        if uc in self._exact["user"]:
                            entry, raw_k, col = self._exact["user"][uc]
                            consider(self._build_hit(entry, "user", raw_k, col, cand, len(uc) + (100 if i == 0 else 0)))
                            break
                if "exact" in self._exact:
                    key = cand.strip() if self._cased("exact") else cand.strip().lower()
                    if key in self._exact["exact"]:
                        entry, raw_k, col = self._exact["exact"][key]
                        consider(self._build_hit(entry, "exact", raw_k, col, cand, len(key)))

            # 3. Domain longest-suffix
            if self._domains:
                dom = extract_domain(cand)
                if dom:
                    parts = dom.split(".")
                    for i in range(len(parts)):
                        sub = ".".join(parts[i:])
                        if sub in self._domains:
                            entry, raw_k, col = self._domains[sub]
                            consider(self._build_hit(entry, "domain", raw_k, col, cand, len(sub)))
                            break  # longest suffix wins

            # 4. Prefix longest-prefix
            if self._prefixes:
                cl = cand.strip() if self._cased("prefix") else cand.strip().lower()
                for pref_l, raw_k, entry, col in self._prefixes:
                    if cl.startswith(pref_l):
                        # Respect separator boundaries unless the prefix itself ends on a separator
                        if len(cl) == len(pref_l) or pref_l[-1] in PREFIX_SEPS or cl[len(pref_l)] in PREFIX_SEPS:
                            consider(self._build_hit(entry, "prefix", raw_k, col, cand, len(pref_l)))
                            break

            # 5. Glob
            if self._globs:
                c = cand.strip()
                for rx, lit_len, raw_k, entry, col in self._globs:
                    if rx.match(c):
                        consider(self._build_hit(entry, "glob", raw_k, col, cand, lit_len))
                        break

            # 6. Regex
            if self._regexes:
                c = cand.strip()
                for rx, raw_k, entry, col in self._regexes:
                    if rx.search(c):
                        consider(self._build_hit(entry, "regex", raw_k, col, cand, len(raw_k)))
                        break

        return best

    def summary(self):
        kinds = ", ".join(f"{col}:{kind}" for col, _, kind in self.key_specs)
        scope = f", only {', '.join(sorted(self.only))}" if self.only else ""
        hl = ""
        if self.highlight:
            hl = f", highlights its keys ({self.highlight['bounds']}, {'case-sensitive' if self.case_sensitive else 'any case'})"
            if self.highlight_skipped:
                hl += f", {self.highlight_skipped} network/glob/regex keys not highlighted"
        elif self.case_sensitive:
            hl = ", case-sensitive"
        return f"{self.name} ({self.count} rows; {kinds}{scope}{hl})"


def build_candidates(match_text, groups=None):
    """Build ordered, deduplicated candidate strings from a hit's matched text and capture groups."""
    out = []
    seen = set()

    def add(val):
        s = str(val or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)

    add(match_text)
    if isinstance(groups, dict):
        for v in (groups.get("n") or {}).values():
            if v is not None:
                add(v)
        for v in groups.get("l") or ():
            if v is not None:
                add(v)
    elif isinstance(groups, list):
        for v in groups:
            if v is not None:
                add(v)
    return out


def make_pin_rule(match_text, result):
    """Build a Prism rule dict for pinning a lookup hit across all tabs."""
    raw = (result.get("matchedValue") or match_text or "").strip()
    kind = result.get("kind", "exact")
    flags = "" if result.get("case") else "i"

    if kind in ("ip", "cidr"):
        ip = extract_ip(raw)
        # If the hit was a full URL or ip:port, pin the address itself (keep defanged bare IPs intact)
        if ip is not None and (_URL_RE.match(defang(raw)) or (ip.version == 4 and ":" in raw)):
            raw = str(ip)
        escaped = _js_escape(raw)
        if ip is not None and ip.version == 4:
            # Allow IPv4 followed by :port or preceded by key:10.0.1.21
            pattern = r"(?<![\w.])" + escaped + r"(?![\w]|\.\d)"
            flags = ""
        else:
            pattern = r"(?<![0-9a-fA-F:])" + escaped + r"(?![0-9a-fA-F:])"
            flags = "i"
    elif kind == "domain":
        if _URL_RE.match(defang(raw)):
            dom = extract_domain(raw)
            if dom:
                raw = dom
        escaped = _js_escape(raw)
        pattern = r"(?<![\w.-])" + escaped + r"(?![\w.-])"
    elif kind in ("host", "user", "hash", "exact"):
        if kind == "host" and _URL_RE.match(defang(raw)):
            raw = _url_host(defang(raw)) or raw  # matched inside a URL: pin the host, not that one URL
        escaped = _js_escape(raw)
        lead = r"(?<![\w-])" if raw and re.match(r"[\w-]", raw[0]) else ""
        trail = r"(?![\w-])" if raw and re.match(r"[\w-]", raw[-1]) else ""
        pattern = lead + escaped + trail
    else:
        pattern = _js_escape(raw)

    desc_parts = []
    if result.get("desc"):
        desc_parts.append(result["desc"])
    matched_key = result.get("matchedKey", "")
    if kind == "cidr" and matched_key:
        desc_parts.append(f"in {matched_key}")
    elif kind == "domain" and matched_key and matched_key.lower().lstrip("*.") != raw.lower():
        desc_parts.append(f"domain {matched_key}")
    elif kind in ("prefix", "glob", "regex") and matched_key:
        desc_parts.append(f"matches {matched_key}")
    elif not desc_parts and result.get("source"):
        desc_parts.append(f"from {result['source']}")

    rule = {
        "name": result.get("name") or raw[:40],
        "pattern": pattern,
        "flags": flags,
        "style": result.get("style") or "fill",
        "on": True,
        "desc": "; ".join(desc_parts),
    }
    if result.get("color"):
        rule["color"] = result["color"]
    if result.get("extra"):
        rule["extra"] = dict(result["extra"])
    return rule


class LookupEngine:
    """Manages one or more CSV/TSV lookup tables (files or directories) with hot-reload support."""

    def __init__(self, specs=None):
        self.specs = list(specs or [])
        self.tables = []
        self.errors = []  # files skipped (or kept at their last good version) on the last load
        self._mtimes = {}  # Path -> mtime

    def __bool__(self):
        return bool(self.tables)

    def resolve(self):
        """Expand file/directory specs into an ordered list of (Path, explicit_keys_or_None)."""
        resolved = []
        seen = set()
        for spec in self.specs:
            path, explicit_keys = split_spec_keys(spec)
            if path.is_dir():
                found = sorted(
                    {f for pat in LOOKUP_FILES for f in path.glob(pat) if f.is_file() and not f.name.startswith(".")},
                    key=lambda f: f.name.lower(),
                )
                for f in found:
                    rf = f.resolve()
                    if rf not in seen:
                        seen.add(rf)
                        resolved.append((f, explicit_keys))
            else:
                rf = path.resolve() if path.exists() else path
                if rf not in seen:
                    seen.add(rf)
                    resolved.append((path, explicit_keys))
        return resolved

    def load(self, warn=None):
        """Load all configured lookup files. A file that can't be read or parsed is skipped with a warning (or, if it
        loaded before, its last good version is kept) so one bad table never switches off the rest; its problem is
        in self.errors. A path that doesn't exist at all still raises OSError: that's a typo in the command."""
        resolved = self.resolve()
        before = {t.path: t for t in self.tables}
        tables, mtimes, errors = [], {}, []
        for path, explicit_keys in resolved:
            mtimes[path] = path.stat().st_mtime
            try:
                tables.append(LookupTable(path, explicit_keys=explicit_keys, warn=warn))
            except (ValueError, csv.Error, OSError) as e:
                msg = str(e)
                msg = msg if msg.startswith(path.name + ":") else f"{path.name}: {msg}"
                if path in before:
                    tables.append(before[path])
                    msg += " (still using the last version that loaded)"
                else:
                    msg += " (skipped)"
                errors.append(msg)
                if warn:
                    warn(msg)
        self.tables = tables
        self._mtimes = mtimes
        self.errors = errors
        return self.tables

    def needs_reload(self):
        """True if any lookup file was added, removed, or modified since the last load."""
        if not self.specs:
            return False
        try:
            resolved = self.resolve()
            current = {path: path.stat().st_mtime for path, _ in resolved}
        except OSError:
            return True
        return current != self._mtimes

    def snapshot_mtimes(self):
        """Record current mtimes even after a failed reload so a broken file isn't retried every second."""
        current = {}
        for path, _ in self.resolve():
            try:
                current[path] = path.stat().st_mtime
            except OSError:
                pass
        self._mtimes = current

    def lookup(self, match_text, rule_name=None, groups=None):
        """Query all loaded tables and return matches ordered by specificity, then table order."""
        if not self.tables:
            return []
        candidates = build_candidates(match_text, groups)
        if not candidates:
            return []
        hits = []
        for idx, table in enumerate(self.tables):
            h = table.query(candidates, rule_name=rule_name)
            if h is not None:
                hits.append((h["_rank"], idx, h))
        hits.sort(key=lambda x: (x[0], x[1]))
        out = []
        for _, _, h in hits:
            clean = {k: v for k, v in h.items() if k != "_rank"}
            out.append(clean)
        return out

    def total_entries(self):
        return sum(t.count for t in self.tables)

    def highlight_rules(self):
        """Rules generated by tables with `# highlight:`, in table order."""
        return [r for t in self.tables for r in t.highlight_rules()]
