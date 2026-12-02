# Prism CDP

Prism highlighting on every page you visit in Microsoft Edge or Google Chrome, driven from a small Python controller over the Chrome DevTools Protocol. No extension needed.

Same engine as [Prism](https://jon.glass/prism/): regex rules color matches as pages load and change, and hovering a hit shows its rule, its notes and capture groups. Your signatures come from a CSV file, and any extra columns (severity, MITRE ID, ticket…) show on the hover card.

**Good for:** Seeing your indicators and patterns in the consoles you already work in, like ticket queues, EDR and SIEM pages and web chat, without copying text out.

**Post:** [Painting Every Page With Your Own Patterns](https://jon.glass/blogsabout/painting-every-page-with-your-own-patterns/)

![Prism CDP on the Case 01 briefing](images/overview.png)

## Run it

```sh
git clone https://github.com/glassdfir/prism-cdp
cd prism-cdp
python3 prism_cdp.py --rules my-signatures.csv
```

Edge opens with its own Prism profile, and every tab you open in that window gets highlighted. Your normal browser windows stay open alongside it. The first time, sign in to whatever sites you need in the Prism window. Sign-ins persist between runs.

**Chrome:** add `--chrome` (or `--browser chrome`). If you don't name a browser and Edge isn't installed, Prism uses Chrome. Each browser gets its own profile folder, `~/.prism-cdp/edge-profile` or `~/.prism-cdp/chrome-profile`. `--browser` also takes the path to any other Chromium browser, and `PRISM_BROWSER` sets a default.

Edit the rules file and every open tab picks up the change within a second. With no `--rules`, Prism uses `./rules.csv` or `./rules.prism.json` from the folder you run it in, if either exists. `--starter` uses `starter.csv`. No rules are built into the code.

## Rules files

**CSV** (or `.tsv`) is the easiest to maintain. You need a header row, then one signature per row:

```csv
# Lines starting with # are comments
name,pattern,flags,color,style,on,desc,severity,mitre
Cred dumping,\b(?:mimikatz|sekurlsa)\b,i,#ef5b5b,fill,yes,Credential theft tooling,high,T1003
IPv4,"\b(?:\d{1,3}\.){3}\d{1,3}\b",,#4c8dff,,,,low,
```

- Only `pattern` is required. Write patterns as you would in a regex tester, with no JSON escaping. They're JavaScript regular expressions.
- Quote any cell that contains a comma. `{1,3}` is the usual culprit. If you forget, Prism puts the pieces back into the pattern and warns you which line it fixed.
- `flags`: any of `i m s u`. `color`: `#rrggbb` (one is picked if blank). `style`: `fill`, `underline`, `box` or `text`. `on`: blank or `yes` runs the rule, while `no`, `off`, `false` or `0` keeps it but skips it.
- Header names aren't case-sensitive, and common alternatives work: `signature`/`title` for name, `regex` for pattern, `description`, `enabled`, `colour`.
- **Any other column** (severity, MITRE ID, ticket, owner…) is shown on the hover card under the description.
- **Links:** `[text](https://...)` and bare `https://` or `mailto:` addresses in a description, an extra column or a lookup table's columns become links on the hover card. Click one to open it in a new tab. Only `http`, `https` and `mailto` links are made; anything else stays plain text.
- Saved from Excel? That works too, for rules and lookup tables alike: "CSV UTF-8", plain "CSV" on Windows (Windows-1252, where a curly apostrophe is byte 0x92), and "Unicode Text" (UTF-16). Anything that isn't UTF-8 gets a one-line note naming the file and the first odd character.

### Edit them in the page

Click **Rules** on the Prism control in any tab for the rules editor. Each rule has an on/off switch, a color, its name, the pattern (checked as you type, with the browser's own error if it doesn't compile), flags, a style and notes, plus any extra CSV columns like severity or ticket. Every rule shows how many hits it has on the page, so you can see what a change does. Add, delete and reorder rules, then **Save**:

- The rules are written back to the `--rules` file and every tab updates. A `.prism.json` stays in Prism's format, so it still opens in the web app. A CSV keeps its comment lines, column names and extra columns; a column is added only if a rule needs one (a color, a style, a rule switched off).
- Rules that didn't come from a file of yours (`--starter`, a link, or none at all) are saved to `rules.prism.json` in the folder you ran Prism CDP from, the file it loads by default next time. The bundled `starter.csv` is never changed.
- **Paste…** and **Starter rules** fill the editor with those rules as a draft: **Save** keeps them, **Cancel** throws them away.

![The rules editor](images/editor.png)

Saving goes through a channel that only exists in Prism's isolated world, so the page's own scripts can't call it or see your rules, and the controller decides which file is written.

### Lookups: enrich on hover and pin as rules

Give Prism CDP one or more local CSV/TSV reference tables (or a folder of them) and hovering any matching hit automatically enriches the hover card from Python—no network requests, no page reload:

```sh
python3 prism_cdp.py --rules my-signatures.csv --lookup examples/subnets.csv --lookup examples/assets.csv
python3 prism_cdp.py --rules my-signatures.csv --lookup ./lookups/
```

Prism detects how to index each table from its header row:

| Key column(s) | How it matches |
|---|---|
| `cidr`, `subnet`, `network`, `range` | Longest-prefix IPv4/IPv6 CIDR match (defanged `[.]`/`[:]`, `ip:port`, and URLs handled) |
| `ip`, `ipv4`, `ipv6`, `address` | Exact canonical IP (or CIDR if the cell has `/`). `address` counts only when most of its values are IPs, so a street-address column is left alone |
| `domain`, `fqdn`, `suffix`, `dns` | Longest-suffix domain match (`a.b.files.example` matches `files.example`; extracts host from URLs) |
| `host`, `hostname`, `asset`, `computer`, `device` | Exact hostname, falling back from FQDN (`wks-01.corp.local` → `wks-01`) |
| `user`, `username`, `account`, `email`, `upn` | Exact identity, falling back past `DOMAIN\` or `@domain` |
| `hash`, `sha256`, `sha1`, `md5`, `imphash` | Exact lowercase hex hash |
| `prefix`, `path`, `regkey`, `registry`, `url_prefix` | Longest-prefix match respecting path/registry separators |
| `glob`, `wildcard` | Wildcard pattern (`WKS-FIN-*`) |
| `regex` | Regular expression (a `pattern` column too, when named in `# keys:`) |
| `event_id`, `mitre`, `port`, `cve`, `sid`, `ioc`, `acronym`, `term`, `keyword` | Exact case-insensitive match (case-sensitive with `# case: sensitive`). Generic columns (`id`, `key`, `value`) are keys only when named in `# keys:`, since exports often use them for something else |

One CSV can index **multiple key columns** at once (for example, a CMDB or EDR asset export with `hostname,ip,user,name,color,desc,owner,criticality`—hovering either `WKS-01` or `10.0.1.21` surfaces the same row and shows its sibling fields). If a value matches multiple tables (like `assets.csv` and `subnets.csv`), every matching source appears on the hover card ordered by specificity.

- **Pin rule:** Each enrichment entry has a **Pin rule** button that promotes that indicator into a high-priority session rule across every open tab. Pinned rules survive reloads of your rules file, appear in the rules editor (so **Save** writes them to disk), and can be managed with `added` / `added clear`.
- **Optional directives** in leading `#` comments above the header: `# keys: col1, col2=domain` (custom key columns/types), `# type: domain` (override matcher type), `# only: Event ID` (scope a table to specific rule names), `# name: Assets` (label shown on the card), `# highlight: word, case` (highlight the table's own keys, below), `# case: sensitive`. You can also pass `--lookup file.csv:col1,col2`.
- **Live reloads:** Editing, adding, or removing lookup files updates every tab's hover enrichment within a second without re-scanning open pages.
- **One bad file doesn't stop the rest.** If a table can't be read (no key column, a typo in a `#` line), Prism says which file and why and loads the others. If it was working before, it keeps using the last version that loaded until you fix it.

### Lookups that highlight themselves

Usually a lookup only enriches text a rule already highlights. Add `# highlight:` to a table and it also highlights its own keys, so the table is the only file you keep up to date. Good for acronyms, glossaries, watchlists of hostnames or users:

```csv
# name: Acronyms
# highlight: word, case
acronym,desc
AD,Active Directory
IR,Incident Response
PoC,Proof of Concept
POC,Point of Contact
```

```sh
python3 prism_cdp.py --rules my-signatures.csv --lookup examples/acronyms.csv
```

`AD` and `IR` light up as whole words in exact case, but not inside `ADMIN` or `FIRE`, and not as `ad`. Hover one for its row. Add a row and every tab highlights it within a second.

- **Options** (any order, commas or spaces): `word` (default: whole words only; `AD-joined` still counts) or `any` (anywhere, even inside words); `case` (exact case; without it any case matches); a style, `fill`, `underline` (default), `box` or `text`; and a `#rrggbb` color. `# highlight: off` turns it off.
- **`case`** also makes the lookup itself case-sensitive, so rows that differ only in case (`PoC`, `POC`) stay apart. It applies to generic keys (`acronym`, `term`, `key`, `ioc`...), prefixes, globs and regexes; domains, hostnames, users, hashes and IPs never depend on case. `# case: sensitive` does the same for a table that doesn't highlight.
- Domains highlight with their subdomains (`a.b.files.example`), IPs and hostnames as whole values. Networks, globs and regexes are still looked up but can't be spelled out as a highlight, so Prism says how many it skipped.
- The generated rule is named after the table and runs after your own rules. It isn't shown in the rules editor and **Save** never writes it to your rules file: the table is where it lives. `status` and `lookups` show it. Its hover rows have no **Pin rule** button, since they're already highlighted.
- `# only:` still works: the table's own rule is always included.

### Build them in Prism

The [Prism](https://jon.glass/prism/) web app is a good place to write rules: paste a sample of the page or log you care about, and you see every match and every capture group as you type the pattern. Prism CDP reads what Prism saves, as it is:

- **A saved file:** Prism → **Sets → Save rules to a file…** downloads a `.prism.json`. Pass it to `--rules`.
- **A link:** Prism → **Sets → Copy a link to these rules**, then paste it in quotes: `--rules "https://jon.glass/prism/#rules=z…"`. A text file holding the link works too.
- **Your downloads folder:** every save downloads a new file, and browsers name repeats `case01 (1).prism.json`, `case01 (2).prism.json`… So point `--rules` at the folder or a pattern, and Prism CDP always uses the newest match. It switches as soon as you save again, and waits if there's nothing there yet:

```sh
python3 prism_cdp.py --rules ~/Downloads/case01*.prism.json
```

A folder (`--rules ~/Downloads`) takes the newest `.prism.json`, `.csv`, `.tsv` or `.json` in it. Each rule's name, pattern, flags, color, style, notes and on/off come across; the indicator flag only matters for Prism's hand-off to Tessera, so it's ignored here.

Runs on macOS, Windows and Linux with Python 3.9 or newer, using the standard library only, so there's nothing to install. The `python3` that comes with macOS is fine. On Windows, use `py prism_cdp.py` (or `python`) from PowerShell or Command Prompt. Prism finds Edge and Chrome (stable, Beta, Dev and Canary) in their usual install folders.

## Three ways to connect

| | Command | Debugging port |
|---|---|---|
| **Pipe** (default on macOS and Linux) | `python3 prism_cdp.py` | None. The controller and the browser talk over a private pipe. |
| **Port** (always on Windows) | `python3 prism_cdp.py --port` | `127.0.0.1:61455` (G-L-A-S-S), so other CDP tools can use the same browser |
| **Attach** | `python3 prism_cdp.py --attach` | Whatever the running browser already has open (61455 unless you name another) |

- `--port` and `--attach` both take another port number if you want one. `--port 0` lets the browser pick any free port.
- `--attach` also accepts `http://host:port` or a `ws://` browser URL.
- Add `--keep-open` to leave the browser running when you quit. You can then `--attach` again later, or point other tools at it. On macOS and Linux it needs `--port` too (`--port --keep-open`): the default private pipe closes with Prism, so nothing could attach to the browser afterwards.
- **Windows always uses a port.** Python can't hand the browser a private pipe there, so the launch opens 61455 (or the port you pick). If something already holds that port, Prism says so and suggests `--attach` or `--port 0`.

**Know what an open port means.** Any program running as you on this computer can connect to `127.0.0.1:61455` and take full control of that browser, including the sessions of every site you're signed in to in the Prism profile. That's why macOS and Linux use the pipe unless you ask for a port. On Windows the port is the only option, so quit Prism when you're done (that closes the browser and the port with it), and keep sensitive sign-ins out of that profile.

Recent Chrome and Edge versions ignore the remote-debugging switches when used with your everyday profile. That's why Prism always launches with a separate one. To attach to a browser you started yourself, start it with its own profile too:

```sh
# macOS
"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" --remote-debugging-port=61455 --user-data-dir="$HOME/.prism-cdp/edge-profile"
"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --remote-debugging-port=61455 --user-data-dir="$HOME/.prism-cdp/chrome-profile"
```

```powershell
# Windows
& "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe" --remote-debugging-port=61455 --user-data-dir="$HOME\.prism-cdp\edge-profile"
& "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" --remote-debugging-port=61455 --user-data-dir="$HOME\.prism-cdp\chrome-profile"
```

## VS Code

Prism CDP works in Visual Studio Code too, since it's built on the same engine as Edge and Chrome:

```sh
python3 prism_cdp.py --vscode --lookup lookups/ C:\cases\case01\evidence.log
```

- **A separate VS Code window** with its own profile, so it runs beside your usual one. Your extensions are shared; settings and sign-ins start fresh in `~/.prism-cdp/vscode-profile` (or `--profile`). Files and folders named on the command line open in it.
- **Highlights the editor, the explorer, panels, and webviews: extension panels like Claude's chat, and Markdown and other previews.** Not the integrated terminal: it draws its text as an image, so there's no text to highlight.
- **Long lines just work.** VS Code's editor cuts each line into pieces of about 50 characters, even through the middle of a hash or a URL, so Prism matches each editor line as a whole and maps the hits back onto the pieces. Only the lines on screen exist in the page, so the rest are highlighted as you scroll to them.
- **It always uses a port** (61455 by default): VS Code can't take the private pipe. The same caution applies as for Edge on Windows: any program running as you can drive that window while it's open.
- **It stays open when Prism quits**, since it's an editor holding your work, and its port stays open until you close the window. Run `--vscode` again and Prism picks that window back up instead of opening another.
- Started VS Code yourself? `code --remote-debugging-port=61455 --user-data-dir=<folder>` then `python3 prism_cdp.py --attach`. Check your organization allows it first: open `http://127.0.0.1:61455/json/version` in a browser, and JSON means it does.

## Commands

Type these at the `prism_cdp.py` prompt:

| | |
|---|---|
| `status` | Tabs, hit counts, and any rules that aren't running (and why) |
| `on` / `off` | Turn highlighting on or off everywhere |
| `reload` | Re-read the rules and lookup files now |
| `rules <path>` | Switch to another rules file |
| `starter` | Switch to `starter.csv` |
| `lookups` / `lookup <path>` | List loaded lookup tables, add another file or folder, or `lookup clear` |
| `added` / `added clear` | List, or remove, the rules pinned from lookups this session |
| `open <url>` | Open a new tab |
| `quit` (or Ctrl+C, or Ctrl+Break on Windows) | Remove Prism from every page and exit. Closes the browser if Prism launched it, unless `--keep-open`. |

Each tab also gets the floating **Prism** control (bottom right): **Rules** opens the editor, **Off** turns highlighting off in that tab, and **✕** removes Prism from it until the tab reloads. `--no-ui` hides that control. Other options: `--off` (start with highlighting off), `--no-copy` (no copy buttons on the hover card), `--no-match` (don't repeat the matched text on the hover card; capture groups still show), `--lookup FILE|FOLDER` (repeatable CSV/TSV lookup tables or folder for hover enrichment and pinning), `--context [N]` (also show the text around each hit on the hover card, N characters each side, 100 if you leave N out; it's off by default because on a live page that text is already on screen), `--browser PATH` or `PRISM_BROWSER` (another Chromium browser), `--browser-arg ARG`, `--profile DIR`, `-v`.

## How it stays out of the way

- **Invisible to the page.** The engine runs in its own isolated world, like an extension's content script. Page scripts can't see it or its rules, and can't reach the controller.
- **No changes to the page's DOM text.** Highlights use the CSS Custom Highlight API. The hover card and the control are two elements with closed shadow roots, and their styles are constructed stylesheets, so they render even on pages with a strict Content Security Policy.
- **Leaves nothing behind.** On `quit`, or when you detach from a browser you attached to, Prism stops in every frame and removes its highlights, styles and elements. It also unregisters its scripts and releases every tab.
- **No network requests, nothing saved.** Rules travel from the controller into each page's memory only.
- **Frames too.** Cross-origin iframes run in their own processes. Prism attaches to those as they appear, and new tabs are briefly held until the engine is registered, so nothing loads unhighlighted.
- **Runaway patterns are paused.** Each pattern is first test-run in a background worker. Where a page blocks that worker (strict CSPs, and Trusted Types on Microsoft 365), each pattern is timed on the page instead, on small inputs that grow until catastrophic backtracking like `(a+)+$` shows itself. `status` lists any paused rules.
- `edge://`, `about:`, extension and DevTools pages are skipped.

## Limits

- Text inside a page's own shadow roots (some web components) isn't scanned.
- Matches can't span differently formatted text (for example, half bold).
- Calling `Runtime.enable` is detectable by some sites' bot checks. Prism doesn't hide that it's using CDP.

## Files

- `prism_cdp.py` is the controller: launching and attaching, the pipe and WebSocket transports, tab and frame tracking, and live rule reloads.
- `lookup.py` is the local multi-type lookup engine: CIDR subnets, IPs, domain suffixes, multi-column asset tables, users, hashes, path/registry prefixes, globs, regexes, and exact keys.
- `examples/case01.prism.json` and `examples/case01.csv` hold the rules from the screenshot, for [Case 01](https://jon.glass/cases/arclight/): `python3 prism_cdp.py --rules examples/case01.prism.json https://jon.glass/cases/arclight/`. The `.prism.json` file also opens in the Prism web app (**Sets → Load rules from a file…**) if you want to edit it there.
- `examples/subnets.csv`, `examples/assets.csv`, and `examples/domains.csv` are example `--lookup` tables for live hover enrichment and pinning. `examples/acronyms.csv` is one that highlights its own keys.
- `starter.csv` holds starter DFIR signatures (tooling, URLs, IPs, hashes, paths, registry keys and more). It's also offered by the **Starter rules** button in each tab, and it's a working example of the CSV format.
- `engine.js` is the highlighter injected into every page, adapted from Prism's.

## License

MIT © 2026 [Jon Glass](https://jon.glass/). Use it however you like; just keep the copyright notice. See [LICENSE](LICENSE).
