"""A combat's report: a page that opens on its own, offline and depending on nothing."""
from __future__ import annotations

import html
from typing import Any

from . import pixels
from .theme import MEANING, STATUS, is_open, plural, posture, ranked, severity

POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"
CSS = """
:root{color-scheme:dark;--ground:#000;--line:#262626;--dim:#444;--mute:#949494;--ink:#fff;--red:#ff3333;
--mono:'IBM Plex Mono',ui-monospace,Menlo,Consolas,monospace}
*{box-sizing:border-box;margin:0;padding:0;min-width:0}
body{background:var(--ground);color:var(--ink);font:15px/1.55 'IBM Plex Sans',system-ui,sans-serif;padding:clamp(20px,4vw,56px);overflow-wrap:anywhere}
.wrap{max-width:920px;margin:0 auto}svg{display:block}
header{display:flex;align-items:center;justify-content:space-between;gap:24px;color:var(--mute);font-size:14px}header svg{color:var(--ink)}
.top{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:32px 64px;padding:clamp(48px,8vw,88px) 0 44px}
.top>div:first-child{flex:1 1 340px}
h1{font-size:clamp(26px,3.4vw,36px);line-height:1.25;font-weight:500;text-wrap:balance}
.top p{margin-top:12px;color:var(--mute)}
.score{display:flex;align-items:flex-end;gap:16px}.score svg{height:clamp(110px,16vw,170px);width:auto}.score svg+svg{height:34px}
.bad{color:var(--red)}.dim{color:var(--mute)}
.track{display:flex;flex-wrap:wrap;gap:16px;list-style:none}
.track li{flex:1 0 110px;display:flex;justify-content:space-between;padding-top:9px;position:relative;border-top:2px solid var(--line);font-size:14px}
.track li::before{content:"";position:absolute;left:0;top:-2px;height:2px;width:var(--w);background:currentColor}
.track b{font-weight:600}
h2{font-size:20px;font-weight:500;margin:64px 0 6px}h2+p{color:var(--mute);margin-bottom:16px}
.f{display:grid;grid-template-columns:26px minmax(0,1fr) auto;gap:0 16px;padding:22px 0 26px;border-top:1px solid var(--line)}
.f i{height:12px;margin-top:6px;background:linear-gradient(90deg,var(--c,var(--ink)) calc(var(--n)*7px),var(--dim) 0);
-webkit-mask:repeating-linear-gradient(90deg,#000 0 5px,transparent 5px 7px);mask:repeating-linear-gradient(90deg,#000 0 5px,transparent 5px 7px)}
.f.open{--c:var(--red)}.f h3{font-size:16px;font-weight:600}.f em{font-style:normal}.f.open em{color:var(--red)}
.f small{grid-column:2/4;font-size:14px;color:var(--mute);white-space:pre-wrap}
dl{grid-column:2/4;display:grid;gap:12px;padding-top:14px}dt{font-size:14px;color:var(--mute)}dd{white-space:pre-wrap}
pre,code{font:13px/1.6 var(--mono);white-space:pre-wrap}
.change{border-top:1px solid var(--line);padding:18px 0}.change h3{display:flex;justify-content:space-between;gap:16px;font-size:15px;font-weight:500;margin-bottom:10px}
.change span{color:var(--mute);font-weight:400}.diff{color:var(--mute)}.add{color:var(--ink);font-weight:600}.del{color:var(--red)}
.row{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:4px 32px;border-top:1px solid var(--line);padding:11px 0}
.row :last-child{color:var(--mute)}
footer{margin-top:72px;padding-top:18px;border-top:1px solid var(--line);color:var(--mute);font-size:14px}
@media(max-width:600px){.row{grid-template-columns:minmax(0,1fr)}}
@media print{:root{color-scheme:light;--ground:#fff;--line:#ddd;--dim:#ccc;--mute:#555;--ink:#000;--red:#c00}body{padding:0}
*{-webkit-print-color-adjust:exact;print-color-adjust:exact}.f,.row{break-inside:avoid}}
"""


def _esc(s: Any) -> str:
    return html.escape(str(s or ""))


def _finding(f: dict[str, Any]) -> str:
    name, level = severity(f)
    refs = "   ".join(x for x in (f"CWE-{f['cwe']}" if f.get("cwe") else "", f.get("owasp", ""), f["fid"]) if x)
    rows = [("Status", _esc(f.get("retest") or MEANING[f["status"]])), ("Proof", _esc(f.get("evidence"))), ("Impact", _esc(f.get("impact"))),
            ("How to fix", _esc(f.get("recommendation"))), ("References", _esc(refs)),
            ("Reproduce it ($URL is your application's address)", f"<pre>{_esc(f['curl'])}</pre>" if f.get("curl") else ""),
            ("Run it yourself, no install (replay.py)",
             f"<details><summary>replay.py</summary><pre>{_esc(f['replay_py'])}</pre></details>" if f.get("replay_py") else "")]
    return (f'<article class="f {f["status"]}" style="--n:{level}"><i></i><h3>{_esc(f["title"])}</h3><em>{STATUS[f["status"]][0]}</em>'
            f'<small>{_esc("   ".join(x for x in (name, f.get("endpoint")) if x))}</small>'
            f'<dl>{"".join(f"<div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in rows if v)}</dl></article>')


def _change(p: dict[str, Any]) -> str:
    lines = p["diff"].rstrip().splitlines()[3:]
    added, gone = (sum(x.startswith(sign) for x in lines) for sign in "+-")
    kind = {"+": ' class="add"', "-": ' class="del"'}
    body = "".join(f"<div{kind.get(x[:1], '')}>{'…' if x.startswith('@@') else _esc(x) or ' '}</div>" for x in lines)
    return (f'<section class="change"><h3>{_esc(p["path"])}<span>{"new file" if p["new"] else f"+{added} −{gone}"}</span></h3>'
            f'<pre class="diff">{body}</pre></section>')


def _section(title: str, note: str, body: str) -> str:
    return f"<section><h2>{title}</h2>{f'<p>{_esc(note)}</p>' if note else ''}{body}</section>" if body else ""


def _rows(pairs: list[tuple[str, str]], tag: str = "span") -> str:
    return "".join(f'<div class="row"><span>{_esc(a)}</span><{tag}>{_esc(b)}</{tag}></div>' for a, b in pairs)


def _duration(seconds: int) -> str:
    return f"{seconds // 60} min {seconds % 60} s" if seconds >= 60 else f"{seconds} s"


def build_html(r: dict[str, Any]) -> str:
    fs, target, found = r["final_score"], r["target"], ranked(r["findings"])
    if r["inconclusive"]:
        verdict, digits, tone = f"No score: {r['inconclusive']}", pixels.svg("--", 160, "No score"), ""
    else:
        verdict, tone = posture(fs), "" if fs["score"] >= 50 else " bad"
        digits = pixels.svg(str(fs["score"]), 160, f"{fs['score']} of 100") + pixels.svg(fs["grade"], 34, f"Grade {fs['grade']}")
    steps = "".join(
        f'<li{"" if s["score"] >= 50 else " class=bad"} style="--w:{max(s["score"], 1)}%"><span>'
        f'{"Attack" if s["phase"] == "post-attack" else _esc(s["phase"].replace("round-", "Defense "))}</span><b>{s["score"]}</b></li>'
        for s in r["score_timeline"])
    left = [f for f in found if is_open(f)]
    note = f"{plural(len(left), 'open', 'open')} of {len(found)}. AEGIS replayed each one on its own." if found else ""
    facts = [_esc(target["source"] or target["upstream"]), f"Mode {_esc(r['mode'])}, {_esc(r['model'])}",
             f"{plural(r['http_calls'], 'request', 'requests')} in {_duration(r['seconds'])}"]
    legend = [(label, MEANING[key]) for key, (label, _) in STATUS.items()]
    return f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{POLICY}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AEGIS, report of {_esc(target['name'])}</title><style>{CSS}</style></head><body><div class="wrap">
<header>{pixels.svg("AEGIS", 26, "AEGIS")}<span>{_esc(r['generated_at'].replace('T', ' ')[:16])}</span></header>
<section class="top"><div><p>{_esc(target['name'])}</p><h1>{_esc(verdict)}</h1><p>{'<br>'.join(facts)}</p></div>
<div class="score{tone}">{digits}</div></section>
<ol class="track">{steps}</ol>
{_section("Worth knowing", "", "".join(f"<p>{_esc(n)}</p>" for n in r["notes"]))}
{_section("Findings", note, "".join(map(_finding, found)))}
{_section("Code changes", "Proposed by the Blue Team and tested on a copy. Use /apply to bring them to your project.", "".join(map(_change, r["patches"])))}
{_section("Unconfirmed", "AEGIS couldn't reproduce these, so they don't count toward the score.", _rows([(u["title"], u["why"]) for u in r["unverified"]]))}
{_section("What each status means", "", _rows(legend)) if found else ""}
<footer>This report says what was found, not all there may be.</footer>
</div></body></html>"""
