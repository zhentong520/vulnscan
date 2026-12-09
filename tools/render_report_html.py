# -*- coding: utf-8 -*-
"""聚合 findings.json → 独立 HTML 报告（零外部依赖，双击即开，可打印）。

用法:
    python render_report_html.py --findings findings.json --out vuln-report.html [--project <名称>] [--engines "..."]

特性:
  - 单文件自包含：数据内嵌 JSON，无 CDN / 无网络请求，离线可开
  - 摘要卡片 + severity 分布条
  - 按 severity / 类型 / 引擎筛选 + 关键字搜索 + 隐藏疑似误报
  - finding 卡片可展开看证据与修复建议
  - 密钥证据沿用聚合层脱敏结果，只显示头尾
  - 打印友好（@media print 自动展开全部）
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from datetime import datetime
from pathlib import Path

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEV_COLOR = {"CRITICAL": "#b91c1c", "HIGH": "#ea580c", "MEDIUM": "#ca8a04",
             "LOW": "#2563eb", "INFO": "#64748b"}
SEV_LABEL = {"CRITICAL": "严重", "HIGH": "高危", "MEDIUM": "中危", "LOW": "低危", "INFO": "提示"}
TYPE_LABEL = {"secret": "密钥泄露", "sca": "依赖漏洞", "sast": "代码缺陷",
              "iac": "IaC 误配", "web": "Web 发现", "container": "容器", "other": "其他"}


def _safe_json(obj) -> str:
    """内嵌 <script> 的 JSON：转义 </ 防提前闭合。"""
    return json.dumps(obj, ensure_ascii=False, default=str).replace("</", "<\\/")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--project", default="目标项目")
    ap.add_argument("--engines", default="")
    ap.add_argument("--not-covered", default="", help="未覆盖项说明（逗号分隔）")
    args = ap.parse_args()

    data = json.loads(Path(args.findings).read_text(encoding="utf-8"))
    findings = data.get("findings", [])
    stats = data.get("stats", {})
    sev = stats.get("by_severity", {})
    engines = args.engines or ", ".join(sorted(stats.get("by_engine", {}).keys())) or "—"
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    is_web = any(e.lower() in ("nuclei", "zap") for e in
                 (args.engines or stats.get("by_engine", {}).keys()))
    auth_line = "自有资产" + ("；Web DAST 已过授权确认闸门（仅限已授权目标）" if is_web else "")

    # 未覆盖项列表
    not_covered = [s.strip() for s in args.not_covered.split(",") if s.strip()]

    payload = {
        "project": args.project, "generatedAt": now, "engines": engines,
        "authLine": auth_line, "notCovered": not_covered,
        "stats": stats, "findings": findings,
    }

    page = TEMPLATE.replace("__PAYLOAD__", _safe_json(payload)) \
                   .replace("__TITLE__", html.escape(args.project))
    Path(args.out).write_text(page, encoding="utf-8")
    print(f"HTML 报告已生成: {args.out}（{stats.get('total', 0)} 条 findings）")
    return 0


TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>漏洞扫描报告 — __TITLE__</title>
<style>
:root{--bg:#f5f7fa;--card:#fff;--ink:#1e293b;--muted:#64748b;--line:#e2e8f0;--accent:#0f172a}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:"Microsoft YaHei","PingFang SC",system-ui,sans-serif;background:var(--bg);color:var(--ink);line-height:1.6}
.wrap{max-width:1080px;margin:0 auto;padding:24px 16px 64px}
header{background:var(--accent);color:#fff;border-radius:14px;padding:28px 32px;margin-bottom:20px}
header h1{font-size:22px;font-weight:700}
header .sub{color:#94a3b8;font-size:13px;margin-top:8px;display:flex;flex-wrap:wrap;gap:6px 18px}
header .sub b{color:#e2e8f0;font-weight:600}
.badge-auth{display:inline-block;margin-top:12px;font-size:12px;color:#86efac;border:1px solid #166534;background:#052e16;border-radius:999px;padding:3px 12px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.card .num{font-size:28px;font-weight:800;line-height:1.1}
.card .lbl{font-size:12px;color:var(--muted);margin-top:4px}
.sevbar{display:flex;height:10px;border-radius:999px;overflow:hidden;background:#e2e8f0;margin:6px 0 20px}
.sevbar i{display:block;height:100%}
.toolbar{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:16px;display:flex;flex-wrap:wrap;gap:10px;align-items:center}
.chip{border:1px solid var(--line);background:#f8fafc;border-radius:999px;padding:4px 14px;font-size:13px;cursor:pointer;user-select:none;transition:.15s}
.chip.on{color:#fff;border-color:transparent}
.chip .n{opacity:.75;font-size:11px;margin-left:3px}
.toolbar input[type=search]{flex:1;min-width:180px;border:1px solid var(--line);border-radius:8px;padding:7px 12px;font-size:13px;outline:none}
.toolbar label.tgl{font-size:13px;color:var(--muted);display:flex;gap:5px;align-items:center;cursor:pointer;white-space:nowrap}
.count-line{font-size:12px;color:var(--muted);margin:0 2px 10px}
.f{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--muted);border-radius:10px;margin-bottom:10px;overflow:hidden}
.f summary{cursor:pointer;padding:13px 16px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;list-style:none}
.f summary::-webkit-details-marker{display:none}
.f summary .arrow{color:var(--muted);font-size:11px;transition:.15s}
.f[open] summary .arrow{transform:rotate(90deg)}
.sev{font-size:11px;font-weight:700;color:#fff;border-radius:5px;padding:2px 9px;letter-spacing:.4px}
.f .title{font-weight:600;font-size:14px;flex:1;min-width:200px}
.tag{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:5px;padding:1px 8px;white-space:nowrap}
.f .body{padding:0 16px 14px;font-size:13px}
.f .body .row{margin-top:8px;display:flex;gap:8px}
.f .body .k{color:var(--muted);min-width:64px;flex-shrink:0}
.f .body code,.f .body pre{font-family:Consolas,"JetBrains Mono",monospace;font-size:12px;background:#f1f5f9;border-radius:6px;padding:2px 7px;word-break:break-all}
.f .body pre{padding:10px 12px;white-space:pre-wrap;max-height:200px;overflow:auto}
.fix{background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;padding:10px 12px;margin-top:8px}
.warn-fp{background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:8px 12px;margin-top:8px;color:#92400e;font-size:12px}
section.foot{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 22px;margin-top:24px;font-size:13px}
section.foot h2{font-size:15px;margin-bottom:8px}
section.foot ul{padding-left:20px;color:var(--muted)}
section.foot li{margin-top:4px}
.empty{text-align:center;color:var(--muted);padding:48px 0;font-size:14px}
@media print{body{background:#fff}.toolbar{display:none}.f{break-inside:avoid}details{open:true}.f summary{cursor:default}}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>🛡️ 漏洞扫描报告：<span id="proj"></span></h1>
    <div class="sub">
      <span>生成时间 <b id="gen"></b></span>
      <span>引擎 <b id="eng"></b></span>
      <span>发现总计 <b id="total"></b> 条</span>
    </div>
    <span class="badge-auth" id="auth"></span>
  </header>

  <div class="cards" id="cards"></div>
  <div class="sevbar" id="sevbar"></div>

  <div class="toolbar">
    <span class="chip on" data-sev="">全部</span>
    <span class="chip" data-sev="CRITICAL">严重</span>
    <span class="chip" data-sev="HIGH">高危</span>
    <span class="chip" data-sev="MEDIUM">中危</span>
    <span class="chip" data-sev="LOW">低危</span>
    <input type="search" id="q" placeholder="搜索标题 / 文件 / CVE / 依赖…">
    <label class="tgl"><input type="checkbox" id="hfp"> 隐藏疑似误报</label>
  </div>
  <div class="count-line" id="count"></div>
  <div id="list"></div>

  <section class="foot">
    <h2>未覆盖项</h2>
    <ul id="nc"></ul>
    <h2 style="margin-top:14px">局限</h2>
    <ul>
      <li>开源 SAST 无跨文件污点分析；SCA 只报"依赖存在 CVE"，不做可达性分析；业务逻辑漏洞（越权/竞态/IDOR）不在模式匹配覆盖范围内。</li>
      <li>CVSS 分级 ≠ 实际风险，请结合业务上下文判断修复顺序。</li>
    </ul>
  </section>
</div>

<script id="payload" type="application/json">__PAYLOAD__</script>
<script>
const D = JSON.parse(document.getElementById('payload').textContent);
const SEV_ORDER=["CRITICAL","HIGH","MEDIUM","LOW","INFO"];
const SEV_COLOR={CRITICAL:"#b91c1c",HIGH:"#ea580c",MEDIUM:"#ca8a04",LOW:"#2563eb",INFO:"#64748b"};
const SEV_LABEL={CRITICAL:"严重",HIGH:"高危",MEDIUM:"中危",LOW:"低危",INFO:"提示"};
const TYPE_LABEL={secret:"密钥泄露",sca:"依赖漏洞",sast:"代码缺陷",iac:"IaC 误配",web:"Web 发现",container:"容器",other:"其他"};
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
document.getElementById('proj').textContent=D.project;
document.getElementById('gen').textContent=D.generatedAt;
document.getElementById('eng').textContent=D.engines;
document.getElementById('total').textContent=D.stats.total??D.findings.length;
document.getElementById('auth').textContent='✓ 授权状态：'+D.authLine;

// 摘要卡片
const sev=D.stats.by_severity||{};
const actionable=(D.stats.actionable!=null)?D.stats.actionable:D.findings.filter(f=>!f.likely_fp).length;
let cards=`<div class="card"><div class="num">${D.stats.total??D.findings.length}</div><div class="lbl">去重后总发现</div></div>`;
for(const s of SEV_ORDER){ if(sev[s]) cards+=`<div class="card"><div class="num" style="color:${SEV_COLOR[s]}">${sev[s]}</div><div class="lbl">${SEV_LABEL[s]}</div></div>`; }
cards+=`<div class="card"><div class="num" style="color:#16a34a">${actionable}</div><div class="lbl">待处置（排除误报）</div></div>`;
document.getElementById('cards').innerHTML=cards;

// severity 分布条
const totalAll=Object.values(sev).reduce((a,b)=>a+b,0)||1;
document.getElementById('sevbar').innerHTML=SEV_ORDER.filter(s=>sev[s]).map(s=>`<i style="width:${(sev[s]/totalAll*100).toFixed(1)}%;background:${SEV_COLOR[s]}" title="${SEV_LABEL[s]} ${sev[s]}"></i>`).join('');

// 未覆盖项
document.getElementById('nc').innerHTML=(D.notCovered&&D.notCovered.length)?D.notCovered.map(x=>`<li>${esc(x)}</li>`).join(''):'<li>（本次未提供未覆盖项说明）</li>';

// 列表渲染 + 筛选
let curSev=""; let showAll=true;
const qEl=document.getElementById('q');
function render(){
  const kw=qEl.value.trim().toLowerCase();
  const shown=D.findings.filter(f=>{
    if(curSev && f.severity!==curSev) return false;
    if(!showAll && f.likely_fp) return false;
    if(kw){ const hay=JSON.stringify(f).toLowerCase(); if(!hay.includes(kw)) return false; }
    return true;
  });
  const order={CRITICAL:0,HIGH:1,MEDIUM:2,LOW:3,INFO:4};
  shown.sort((a,b)=>(order[a.severity]??9)-(order[b.severity]??9));
  document.getElementById('count').textContent=`显示 ${shown.length} / ${D.findings.length} 条`;
  const list=document.getElementById('list');
  if(!shown.length){ list.innerHTML='<div class="empty">没有匹配的发现</div>'; return; }
  list.innerHTML=shown.map(f=>{
    const c=SEV_COLOR[f.severity]||"#64748b";
    const det=(f.detected_by||[]).map(d=>`<span class="tag">🔍 ${esc(d)}</span>`).join('');
    const loc=(f.file?`<span class="tag">📄 ${esc(f.file)}${f.line?':'+f.line:''}</span>`:'');
    const pkg=f.package?`<span class="tag">📦 ${esc(f.package)}@${esc(f.version||'')}</span>`:'';
    const cve=f.cve?`<span class="tag">🏷️ ${esc(f.cve)}</span>`:'';
    const typ=TYPE_LABEL[f.type]||TYPE_LABEL.other;
    let rows='';
    if(f.package&&f.fixed_version) rows+=`<div class="row"><span class="k">升级</span><span><code>${esc(f.package)}</code> → <b style="color:#16a34a">${esc(f.fixed_version)}</b>（升级依赖即可解决）</span></div>`;
    if(f.cwe) rows+=`<div class="row"><span class="k">CWE</span><span><code>${esc(f.cwe)}</code></span></div>`;
    if(f.evidence) rows+=`<div class="row"><span class="k">证据</span><pre>${esc(f.evidence)}</pre></div>`;
    if(f.remediation) rows+=`<div class="fix"><b>🛠 修复建议：</b>${esc(f.remediation)}</div>`;
    if(f.likely_fp) rows+=`<div class="warn-fp">⚠️ 命中于测试/示例/文档路径，疑似误报或低影响，请人工复核</div>`;
    return `<details class="f" style="border-left-color:${c}">
      <summary><span class="arrow">▶</span>
        <span class="sev" style="background:${c}">${SEV_LABEL[f.severity]||f.severity}</span>
        <span class="title">${esc(f.title||'unknown')}</span>
        <span class="tag">${typ}</span>${det}${loc}${pkg}${cve}
      </summary>
      <div class="body">${rows||'<div class="row"><span class="k">详情</span><span>—</span></div>'}</div>
    </details>`;
  }).join('');
}
document.querySelectorAll('.chip[data-sev]').forEach(ch=>{
  ch.addEventListener('click',()=>{
    document.querySelectorAll('.chip[data-sev]').forEach(x=>x.classList.remove('on'));
    ch.classList.add('on'); curSev=ch.dataset.sev; render();
    if(curSev){ ch.style.background=SEV_COLOR[curSev]; } else { ch.style.background=''; }
  });
});
document.getElementById('hfp').addEventListener('change',e=>{showAll=!e.target.checked;render();});
qEl.addEventListener('input',render);
render();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    sys.exit(main())
