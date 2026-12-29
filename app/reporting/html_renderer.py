"""Standalone self-contained HTML approval package generator (no server required)."""
from __future__ import annotations

import html
import json

from app.schemas.package import ApprovalPackage


def render_html_report(pkg: ApprovalPackage) -> str:
    """Embed the ApprovalPackage JSON safely into a rich, zero-dependency interactive HTML report."""
    # Escape closing script tags so untrusted evidence content can never break out of <script>.
    safe_json = json.dumps(pkg.model_dump(), ensure_ascii=False).replace("</", "<\\/")
    title_esc = html.escape(f"{pkg.package_id} — {pkg.title}")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title_esc}</title>
<style>
  :root {{
    --bg: #0b1020; --surface: #121a30; --surface2: #18223d; --border: #263458;
    --text: #e6ecf7; --muted: #94a3c2; --accent: #58a6ff; --good: #2ecc71;
    --warn: #f59e0b; --bad: #ef4444; --purple: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1220px; margin: 0 auto; padding: 20px; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 16px; flex-wrap: wrap; }}
  .badge {{ display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; border: 1px solid var(--border); background: var(--surface2); }}
  .sev-SEV1, .bad {{ background: rgba(239,68,68,.15); border-color: rgba(239,68,68,.5); color: #fca5a5; }}
  .sev-SEV2, .warn {{ background: rgba(245,158,11,.15); border-color: rgba(245,158,11,.5); color: #fcd34d; }}
  .good {{ background: rgba(46,204,113,.15); border-color: rgba(46,204,113,.5); color: #86efac; }}
  .info {{ background: rgba(88,166,255,.15); border-color: rgba(88,166,255,.5); color: #93c5fd; }}
  .grid4 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 14px; }}
  .card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px; margin-bottom: 14px; }}
  .card h3 {{ margin: 0 0 8px 0; font-size: 13px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }}
  .scorecard {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }}
  .metric {{ background: var(--surface2); border: 1px solid var(--border); border-radius: 8px; padding: 10px; }}
  .metric .k {{ font-size: 11px; color: var(--muted); text-transform: uppercase; }}
  .metric .v {{ font-size: 18px; font-weight: 700; margin-top: 2px; }}
  details {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 12px; overflow: hidden; }}
  summary {{ padding: 13px 16px; cursor: pointer; font-weight: 600; background: var(--surface2); user-select: none; }}
  details .body {{ padding: 14px 16px; }}
  .cite {{ display: inline-block; font-family: ui-monospace, monospace; font-size: 11px; padding: 2px 7px; margin: 2px 4px 2px 0; border-radius: 6px; background: rgba(88,166,255,.16); color: #93c5fd; border: 1px solid rgba(88,166,255,.4); cursor: pointer; }}
  .cite:hover {{ background: rgba(88,166,255,.3); }}
  pre {{ background: #070b16; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 12px; margin: 8px 0; white-space: pre-wrap; }}
  .diff-add {{ color: #86efac; display: block; background: rgba(46,204,113,.09); }}
  .diff-del {{ color: #fca5a5; display: block; background: rgba(239,68,68,.09); }}
  .step {{ border-left: 3px solid var(--border); padding: 8px 12px; margin: 8px 0; background: var(--surface2); border-radius: 0 8px 8px 0; }}
  .step.root_cause {{ border-left-color: var(--bad); }}
  .step.symptom {{ border-left-color: var(--accent); }}
  .step.propagation {{ border-left-color: var(--warn); }}
  .banner {{ padding: 11px 14px; border-radius: 8px; margin-bottom: 12px; font-size: 13px; border: 1px solid; }}
  .drawer {{ position: fixed; top: 0; right: -560px; width: min(540px, 95vw); height: 100vh; background: #0e1629; border-left: 1px solid var(--border); padding: 18px; overflow-y: auto; transition: right .2s ease; z-index: 99; box-shadow: -8px 0 30px rgba(0,0,0,.5); }}
  .drawer.open {{ right: 0; }}
  .line-hi {{ background: rgba(245,158,11,.22); display: block; padding: 0 4px; border-left: 3px solid var(--warn); }}
  .line-norm {{ display: block; padding: 0 4px; color: #cbd5e1; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; }}
</style>
</head>
<body>
<div class="wrap" id="app"></div>
<div class="drawer" id="drawer">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
    <strong id="drawer-title">Evidence</strong>
    <button onclick="closeDrawer()" style="background:var(--surface2);color:var(--text);border:1px solid var(--border);padding:4px 10px;border-radius:6px;cursor:pointer;">Close</button>
  </div>
  <div id="drawer-meta" style="font-size:12px;color:var(--muted);margin-bottom:8px;"></div>
  <pre id="drawer-body"></pre>
</div>
<script id="pkg-data" type="application/json">{safe_json}</script>
<script>
const PKG = JSON.parse(document.getElementById('pkg-data').textContent);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));

function openCite(evId, ls, le) {{
  const rec = PKG.evidence_store[evId];
  if (!rec) return;
  document.getElementById('drawer-title').textContent = `${{rec.evidence_id}} — ${{rec.source_type}}`;
  document.getElementById('drawer-meta').innerHTML =
    `ref: <b>${{esc(rec.source_ref)}}</b> | component: <b>${{esc(rec.component)}}</b> | ts: ${{esc(rec.timestamp)}} | redactions: ${{rec.redactions_applied}} | injection: ${{rec.injection_flagged ? '<span class="badge bad">FLAGGED</span>' : 'clean'}}`;
  const lines = rec.content.split('\\n');
  const start = ls || 1, end = le || lines.length;
  document.getElementById('drawer-body').innerHTML = lines.map((ln, idx) => {{
    const n = idx + 1;
    const cls = (ls && n >= start && n <= end) ? 'line-hi' : 'line-norm';
    return `<span class="${{cls}}"><span style="color:#64748b;display:inline-block;width:36px;">${{n}}</span>${{esc(ln)}}</span>`;
  }}).join('');
  document.getElementById('drawer').classList.add('open');
}}
function closeDrawer() {{ document.getElementById('drawer').classList.remove('open'); }}

function renderCites(cites) {{
  if (!cites || !cites.length) return '';
  return cites.map(c => {{
    const span = c.line_start ? `:${{c.line_start}}${{c.line_end && c.line_end !== c.line_start ? '-' + c.line_end : ''}}` : '';
    return `<span class="cite" onclick="openCite('${{esc(c.evidence_id)}}', ${{c.line_start || 0}}, ${{c.line_end || 0}})">${{esc(c.evidence_id)}}${{span}}</span>`;
  }}).join('');
}}

function renderDiff(diff) {{
  if (!diff) return '<em>No code/config diff proposed.</em>';
  return '<pre>' + diff.split('\\n').map(line => {{
    if (line.startsWith('+') && !line.startsWith('+++')) return `<span class="diff-add">${{esc(line)}}</span>`;
    if (line.startsWith('-') && !line.startsWith('---')) return `<span class="diff-del">${{esc(line)}}</span>`;
    return `<span>${{esc(line)}}</span>`;
  }}).join('\\n') + '</pre>';
}}

function renderGraph(br) {{
  if (!br || !br.nodes || !br.nodes.length) return '<em>No lineage graph available.</em>';
  const color = r => ({{root_cause:'#ef4444', root_and_symptom:'#ef4444', symptom:'#58a6ff', downstream_impact:'#f59e0b', upstream_context:'#64748b'}}[r] || '#475569');
  const nodeIds = new Set(br.nodes.map(n => n.id));
  const indeg = {{}}; const adj = {{}};
  br.nodes.forEach(n => {{ indeg[n.id] = 0; adj[n.id] = []; }});
  (br.edges || []).forEach(e => {{
    if (nodeIds.has(e.source) && nodeIds.has(e.target)) {{
      adj[e.source].push(e.target);
      indeg[e.target] = (indeg[e.target] || 0) + 1;
    }}
  }});
  const layer = {{}}; const q = [];
  br.nodes.forEach(n => {{ if (indeg[n.id] === 0) {{ layer[n.id] = 0; q.push(n.id); }} }});
  let guard = 0;
  while (q.length && guard++ < br.nodes.length * 4) {{
    const cur = q.shift();
    (adj[cur] || []).forEach(nxt => {{
      const nl = (layer[cur] || 0) + 1;
      if (layer[nxt] === undefined || nl > layer[nxt]) layer[nxt] = nl;
      indeg[nxt] -= 1;
      if (indeg[nxt] <= 0) q.push(nxt);
    }});
  }}
  br.nodes.forEach(n => {{ if (layer[n.id] === undefined) layer[n.id] = 0; }});
  const cols = {{}}; let maxCol = 0;
  br.nodes.forEach(n => {{
    const c = layer[n.id]; maxCol = Math.max(maxCol, c);
    (cols[c] = cols[c] || []).push(n);
  }});
  const maxRows = Math.max(1, ...Object.values(cols).map(a => a.length));
  const xStep = 230, yStep = 94, padX = 115, padY = 58;
  const W = Math.max(760, (maxCol + 1) * xStep + 60);
  const H = Math.max(190, maxRows * yStep + 48);
  const pos = {{}};
  Object.entries(cols).forEach(([c, list]) => {{
    const colH = (list.length - 1) * yStep;
    const startY = (H - colH) / 2;
    list.forEach((n, idx) => {{ pos[n.id] = {{ x: padX + Number(c) * xStep, y: startY + idx * yStep }}; }});
  }});
  const edges = (br.edges || []).map(e => {{
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return '';
    const stroke = e.impacted ? '#f59e0b' : '#3b4f7a';
    const x1 = a.x + 86, y1 = a.y, x2 = b.x - 86, y2 = b.y;
    const mx = (x1 + x2) / 2;
    return `<path d="M${{x1}},${{y1}} C${{mx}},${{y1}} ${{mx}},${{y2}} ${{x2}},${{y2}}" fill="none" stroke="${{stroke}}" stroke-width="${{e.impacted?2.5:1.6}}" marker-end="url(#arr)" />`;
  }}).join('');
  const nodes = br.nodes.map(n => {{
    const p = pos[n.id];
    const sub = `${{n.role.replace(/_/g,' ')}}${{n.sla_minutes ? ' · ' + n.sla_minutes + 'm' : ''}}`;
    return `<g><title>${{esc(n.id)}} (type=${{esc(n.type)}}, owner=${{esc(n.owner)}}, criticality=${{esc(n.criticality)}}, sla=${{n.sla_minutes ?? 'n/a'}})</title>
      <rect x="${{p.x-86}}" y="${{p.y-27}}" width="172" height="54" rx="9" fill="#18223d" stroke="${{color(n.role)}}" stroke-width="2.2"/>
      <text x="${{p.x}}" y="${{p.y-6}}" text-anchor="middle" fill="#e6ecf7" font-size="11" font-weight="700">${{esc(n.id.slice(0,24))}}</text>
      <text x="${{p.x}}" y="${{p.y+12}}" text-anchor="middle" fill="#94a3c2" font-size="9.5">${{esc(sub)}}</text></g>`;
  }}).join('');
  return `<svg width="100%" viewBox="0 0 ${{W}} ${{H}}" style="background:#070b16;border:1px solid var(--border);border-radius:8px;">
    <defs><marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#94a3c2"/></marker></defs>
    ${{edges}}${{nodes}}</svg>
    <div style="margin-top:6px;font-size:11px;color:var(--muted);">Layered topological view — Red: Root Cause · Blue: Symptom Alert · Amber: Downstream Impact · Slate: Upstream Context</div>`;
}}

const o = PKG.one_screen_summary || {{}}, c = PKG.compliance || {{}}, d = PKG.diagnosis, r = PKG.remediation, u = PKG.usage || {{}};
let banners = '';
if (c.prompt_injections_flagged > 0) {{
  banners += `<div class="banner bad">⚠ <b>Prompt-Injection Defense Triggered:</b> ${{c.prompt_injections_flagged}} untrusted injection pattern(s) detected, isolated inside &lt;untrusted_data&gt;, ignored, and flagged below.</div>`;
}}
if (d && (d.confidence_label === 'low' || d.insufficient_evidence)) {{
  banners += `<div class="banner warn">◐ <b>Honest Uncertainty:</b> Confidence is <b>${{esc(d.confidence_label.toUpperCase())}}</b> (${{Math.round(d.confidence_score*100)}}%). ${{esc(d.honest_uncertainty_note)}}</div>`;
}}

document.getElementById('app').innerHTML = `
  <div class="header">
    <div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
        <span class="badge sev-${{esc(PKG.observe.severity)}}">${{esc(PKG.observe.severity)}}</span>
        <span class="badge info">${{esc(PKG.workflow_status)}}</span>
        <span class="badge">Rev ${{PKG.revision}}</span>
        <span class="badge">${{esc(PKG.observe.failure_domain)}}</span>
      </div>
      <h1 style="margin:0;font-size:22px;">${{esc(PKG.title)}}</h1>
      <div style="color:var(--muted);font-size:12px;margin-top:4px;">Package ${{esc(PKG.package_id)}} · Generated ${{esc(PKG.generated_at)}} · Model: ${{esc(u.provider)}}/${{esc(u.model_version)}}</div>
    </div>
    <div style="text-align:right;">
      <span class="badge good">READ-ONLY ADVISOR</span>
      <div style="font-size:12px;color:var(--muted);margin-top:4px;">No code/config changes applied</div>
    </div>
  </div>
  ${{banners}}
  <div class="grid4">
    <div class="card"><h3>What Broke</h3><div>${{esc(o.what_broke)}}</div></div>
    <div class="card"><h3>Where</h3><div><b>${{esc(o.where)}}</b></div><div style="font-size:12px;color:var(--muted);margin-top:4px;">Alert hops from root: <b>${{o.hops_from_root_to_symptom ?? 'N/A'}}</b></div></div>
    <div class="card"><h3>Why</h3><div>${{esc(o.why)}}</div></div>
    <div class="card"><h3>What To Change (Proposed)</h3><div>${{esc(o.what_to_change)}}</div><div style="font-size:12px;color:var(--muted);margin-top:4px;">Confidence: <b>${{esc(o.confidence)}}</b></div></div>
  </div>
  <div class="card">
    <h3>Live Compliance & Guardrails Scorecard</h3>
    <div class="scorecard">
      <div class="metric"><div class="k">Read-Only Calls</div><div class="v">${{c.read_only_calls}}</div></div>
      <div class="metric"><div class="k">Blocked Writes</div><div class="v">${{c.blocked_write_attempts}}</div></div>
      <div class="metric"><div class="k">Secrets Masked</div><div class="v">${{c.secrets_masked_total}}</div></div>
      <div class="metric"><div class="k">Injections Flagged</div><div class="v">${{c.prompt_injections_flagged}}</div></div>
      <div class="metric"><div class="k">Citations Verified</div><div class="v">${{c.citations_verified}}/${{c.citations_total}}</div></div>
      <div class="metric"><div class="k">Alert Compression</div><div class="v" style="font-size:15px;">${{Math.round((PKG.observe.compression_ratio||0)*100)}}%</div></div>
    </div>
  </div>
  ${{d ? `<details open><summary>Root Cause Diagnosis & Causal Chain (Click citations to inspect exact lines)</summary><div class="body">
    <p><b>Symptom:</b> ${{esc(d.symptom_summary)}}<br/><b>Root Cause:</b> ${{esc(d.root_cause_summary)}}</p>
    ${{(d.causal_chain||[]).map(s => `<div class="step ${{esc(s.role)}}"><div><b>Step ${{s.step_number}} · ${{esc(s.role.toUpperCase())}}</b> — <code>${{esc(s.component)}}</code></div><div>${{esc(s.claim)}}</div><div>${{renderCites(s.citations)}}</div></div>`).join('')}}
    ${{(d.missing_evidence||[]).length ? `<h4>Missing Evidence</h4><ul>${{d.missing_evidence.map(m => `<li>${{esc(m)}}</li>`).join('')}}</ul>` : ''}}
    ${{(d.critic_challenges||[]).length ? `<h4>Devil's Advocate Critic Checks</h4><ul>${{d.critic_challenges.map(ch => `<li><b>[${{esc(ch.severity.toUpperCase())}} · ${{esc(ch.category)}}]</b> ${{esc(ch.issue)}}</li>`).join('')}}</ul>` : ''}}
  </div></details>` : ''}}
  <details open><summary>Blast Radius & Lineage Graph (${{PKG.blast_radius.downstream_components.length}} downstream impacted)</summary><div class="body">
    ${{renderGraph(PKG.blast_radius)}}
    <div style="margin-top:8px;font-size:12px;color:var(--muted);">Tier-1 at risk: <b>${{esc((PKG.blast_radius.tier1_assets_at_risk||[]).join(', ') || 'none')}}</b> · Impacted SLAs: <b>${{esc((PKG.blast_radius.impacted_slas||[]).join(', ') || 'none')}}</b></div>
  </div></details>
  ${{r ? `<details open><summary>Proposed Remediation — <span style="color:var(--warn)">${{esc(r.patch_validation.status_label)}}</span></summary><div class="body">
    <p><b>Action:</b> ${{esc(r.action_type)}} · <b>Target:</b> <code>${{esc(r.target_repo)}} / ${{esc(r.target_file)}}</code> · <b>Applied:</b> <code>false</code> · <b>Reversibility:</b> <code>${{esc((r.impact_analysis||{{}}).reversibility || 'fully_reversible')}}</code> · <b>Effort:</b> ${{esc(r.estimated_effort || 'TBD')}}</p>
    <p>${{esc(r.description)}}</p>
    ${{renderDiff(r.proposed_diff)}}
    <div class="card" style="margin-top:10px;background:var(--surface2);">
      <h3>Impact Analysis</h3>
      <div><b>Blast Radius:</b> ${{esc((r.impact_analysis||{{}}).blast_radius_summary || 'See lineage graph.')}}</div>
      <div style="font-size:12px;color:var(--muted);margin-top:4px;"><b>Affected Assets:</b> ${{esc(((r.impact_analysis||{{}}).affected_assets||[]).join(', ') || 'none')}} · <b>Owners:</b> ${{esc(((r.impact_analysis||{{}}).affected_owners||[]).join(', ') || 'unassigned')}} · <b>Downtime:</b> ${{esc((r.impact_analysis||{{}}).estimated_downtime || 'none expected')}}</div>
      <div style="font-size:12px;margin-top:4px;"><b>User/Business Impact:</b> ${{esc((r.impact_analysis||{{}}).user_or_business_impact || 'N/A')}}</div>
    </div>
    <div class="grid4" style="margin-top:10px;">
      <div><h4>Risks</h4><ul>${{(r.risks||[]).map(x => `<li>${{esc(x)}}</li>`).join('')}}</ul></div>
      <div><h4>Validation Approach</h4><ul>${{(r.validation_plan||[]).map(x => `<li>${{esc(x)}}</li>`).join('')}}</ul></div>
      <div><h4>Rollback Considerations</h4><ul>${{(r.rollback_plan||[]).map(x => `<li>${{esc(x)}}</li>`).join('')}}</ul>${{r.rollback_trigger ? `<div style="font-size:12px;color:var(--warn);"><b>Rollback trigger:</b> ${{esc(r.rollback_trigger)}}</div>` : ''}}</div>
    </div>
    <div>${{renderCites(r.citations)}}</div>
  </div></details>` : ''}}
  <details><summary>Hypotheses (${{PKG.hypotheses.length}}), Timeline (${{PKG.timeline.length}}) & Loop History (${{PKG.loop_history.length}})</summary><div class="body">
    <table><tr><th>ID</th><th>Status</th><th>Hypothesis</th><th>Evidence</th></tr>
    ${{PKG.hypotheses.map(h => `<tr><td>${{esc(h.hypothesis_id)}}</td><td><span class="badge">${{esc(h.status)}}</span></td><td>${{esc(h.statement)}}<div style="font-size:11px;color:var(--muted);">${{esc(h.notes)}}</div></td><td>${{renderCites(h.supporting_evidence)}}</td></tr>`).join('')}}</table>
    <h4 style="margin-top:14px;">Timeline</h4>
    <table><tr><th>Time</th><th>Component</th><th>Event</th><th>Evidence</th></tr>
    ${{PKG.timeline.map(t => `<tr><td>${{esc(t.timestamp)}}</td><td>${{esc(t.component)}}</td><td>${{esc(t.event)}}</td><td><span class="cite" onclick="openCite('${{esc(t.evidence_id)}}',0,0)">${{esc(t.evidence_id)}}</span></td></tr>`).join('')}}</table>
    ${{PKG.loop_history.length ? `<h4 style="margin-top:14px;">Agent Loop History</h4><ul>${{PKG.loop_history.map(l => `<li>Loop ${{l.loop_number}}: ${{esc(l.from_stage)}} → ${{esc(l.to_stage)}} (${{esc(l.trigger)}}) — ${{esc(l.reason)}}</li>`).join('')}}</ul>` : ''}}
  </div></details>
  <details><summary>Usage Declaration & Reproducibility Metadata</summary><div class="body">
    <table>
      <tr><th>Provider / Model</th><td>${{esc(u.provider)}} / ${{esc(u.model_version)}}</td><th>Temp / Seed</th><td>${{u.temperature}} / ${{u.seed}}</td></tr>
      <tr><th>Tokens (in/out/total)</th><td>${{u.prompt_tokens}} / ${{u.completion_tokens}} / ${{u.total_tokens}}</td><th>LLM / Tool Calls</th><td>${{u.llm_calls}} / ${{u.tool_calls}}</td></tr>
      <tr><th>Wall Time</th><td>${{u.wall_seconds}}s</td><th>Prompt / Playbook Hash</th><td><code>${{esc(u.prompt_bundle_hash)}}</code> / <code>${{esc(u.playbook_bundle_hash)}}</code></td></tr>
    </table>
    <p style="font-size:12px;color:var(--muted);margin-top:8px;">External services: ${{esc((u.external_services||[]).join('; '))}}</p>
  </div></details>
  ${{(c.injection_details||[]).length ? `<details open><summary>Security: Flagged Prompt-Injection Attempts (${{c.injection_details.length}})</summary><div class="body"><table><tr><th>Evidence</th><th>Pattern</th><th>Excerpt (Neutralized)</th><th>Action</th></tr>${{c.injection_details.map(f => `<tr><td><span class="cite" onclick="openCite('${{esc(f.evidence_id)}}', ${{f.line_number||0}}, ${{f.line_number||0}})">${{esc(f.evidence_id)}}</span></td><td>${{esc(f.pattern_name)}}</td><td><code>${{esc(f.matched_excerpt)}}</code></td><td>${{esc(f.action_taken)}}</td></tr>`).join('')}}</table></div></details>` : ''}}
  <div class="card" style="border-color:var(--warn);">
    <h3>Human-in-the-Loop Approval Gate (Hard Boundary)</h3>
    <div style="font-size:13px;">Status: <b>${{esc(PKG.workflow_status)}}</b>. This standalone report is read-only. Use the web dashboard or CLI to record Approve / Reject / Request More Investigation decisions.</div>
    ${{(PKG.human_decisions||[]).length ? `<ul>${{PKG.human_decisions.map(hd => `<li><b>${{esc(hd.decision.toUpperCase())}}</b> by ${{esc(hd.reviewer)}} at ${{esc(hd.decided_at)}} — ${{esc(hd.comment)}}</li>`).join('')}}</ul>` : ''}}
  </div>
`;
</script>
</body>
</html>"""
