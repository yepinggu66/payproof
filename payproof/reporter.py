"""Rich terminal reporter & self-contained Jinja2 single-page HTML audit reporter."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Template
from rich.console import Console
from rich.text import Text

from payproof.models import EvalStatus, EvalSuiteReport


def render_terminal_report(
    report: EvalSuiteReport,
    *,
    html_report_path: Path | None = None,
    console: Console | None = None,
) -> None:
    """Print PayProof's high-signal red/green eval summary table to the terminal."""
    out = console or Console()

    header = Text()
    header.append(f"PayProof v{report.version}", style="bold white")
    header.append(" — Deterministic Billing & RLS Eval Engine", style="dim white")
    if report.demo_mode:
        mode_tag = "  [LOCAL DEMO TARGET: HARDENED]" if report.demo_fixed else "  [LOCAL DEMO TARGET]"
        mode_style = "bold green" if report.demo_fixed else "bold yellow"
        header.append(mode_tag, style=mode_style)

    out.print()
    out.print(header)
    out.print(f"[dim]Target Webhook :[/dim] [cyan]{report.target_webhook}[/cyan]")
    out.print(
        f"[dim]Target Supabase:[/dim] [cyan]{report.target_supabase}[/cyan] "
        f"[dim](table: {report.target_table})[/dim]"
    )
    out.print()

    for r in report.results:
        badge_style = {
            EvalStatus.PASS: "bold green",
            EvalStatus.FAIL: "bold red",
            EvalStatus.SKIP: "bold yellow",
        }[r.status]

        line = Text()
        line.append(f"[{r.status.value:4s}] ", style=badge_style)
        line.append(f"{r.id} ", style="bold white")
        line.append(f"{r.name:<30s}", style="white")
        line.append(f" ({r.duration_ms:>4d}ms)  ", style="dim")

        if r.status == EvalStatus.FAIL:
            line.append(r.summary, style="red")
        elif r.status == EvalStatus.PASS:
            line.append(r.summary, style="green")
        else:
            line.append(r.summary, style="yellow")
        out.print(line)

    out.print()
    out.print("-" * 86, style="dim")

    score_style = "bold green" if report.failed_count == 0 else "bold red"
    risk_banner = (
        "ALL CHECKS PASSED"
        if report.failed_count == 0
        else f"{report.failed_count} CRITICAL REVENUE/SECURITY RISKS FOUND"
    )
    out.print(
        f"[{score_style}]EVAL SCORE: {report.passed_count} / {report.total_count} PASSED"
        f"  |  {risk_banner}[/{score_style}]"
    )
    if html_report_path is not None:
        out.print(f"[dim]HTML Audit Report exported ->[/dim] [bold cyan]{html_report_path}[/bold cyan]")
    out.print()


_HTML_TEMPLATE = Template(
    """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>PayProof Audit Report — {{ report.passed_count }}/{{ report.total_count }} Passed</title>
<style>
  :root {
    --bg: #0b0e14;
    --surface: #121722;
    --surface-2: #181f2e;
    --border: #252f42;
    --text: #e6edf3;
    --muted: #8b949e;
    --pass: #2ea043;
    --pass-bg: rgba(46, 160, 67, 0.14);
    --fail: #f85149;
    --fail-bg: rgba(248, 81, 73, 0.14);
    --warn: #d29922;
    --warn-bg: rgba(210, 153, 34, 0.14);
    --accent: #58a6ff;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px 20px 64px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    line-height: 1.55;
  }
  .container { max-width: 960px; margin: 0 auto; }
  header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 20px;
    padding-bottom: 24px;
    border-bottom: 1px solid var(--border);
  }
  h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }
  .subtitle { color: var(--muted); font-size: 14px; margin: 0; }
  .score-box {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 20px;
    text-align: right;
    min-width: 220px;
  }
  .score-val {
    font-size: 26px;
    font-weight: 700;
    color: {% if report.failed_count == 0 %}var(--pass){% else %}var(--fail){% endif %};
  }
  .score-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .meta-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 12px;
    margin: 20px 0 28px;
  }
  .meta-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    font-size: 13px;
  }
  .meta-card .k { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
  .meta-card .v { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; margin-top: 4px; }
  .eval-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 16px;
    overflow: hidden;
  }
  .eval-card.fail { border-left: 4px solid var(--fail); }
  .eval-card.pass { border-left: 4px solid var(--pass); }
  .eval-card.skip { border-left: 4px solid var(--warn); }
  .eval-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 14px 18px;
    background: var(--surface-2);
    border-bottom: 1px solid var(--border);
  }
  .eval-title { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 15px; }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.05em;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  .badge.PASS { color: var(--pass); background: var(--pass-bg); }
  .badge.FAIL { color: var(--fail); background: var(--fail-bg); }
  .badge.SKIP { color: var(--warn); background: var(--warn-bg); }
  .duration { color: var(--muted); font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .eval-body { padding: 16px 18px; }
  .summary { margin: 0 0 12px; font-size: 14px; font-weight: 500; }
  .summary.FAIL { color: #ff8b85; }
  .summary.PASS { color: #7ee787; }
  .summary.SKIP { color: #e3b341; }
  .evidence-list {
    margin: 0;
    padding-left: 18px;
    color: var(--muted);
    font-size: 13px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  .evidence-list li { margin-bottom: 4px; }
  .remediation {
    margin-top: 16px;
    padding: 14px 16px;
    background: #0d1117;
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  .rem-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; }
  .rem-title { font-size: 13px; font-weight: 600; color: var(--accent); }
  .copy-btn {
    background: var(--surface-2);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 4px 10px;
    font-size: 11px;
    cursor: pointer;
  }
  .copy-btn:hover { border-color: var(--accent); color: var(--accent); }
  pre {
    margin: 0;
    padding: 12px;
    background: #090c10;
    border: 1px solid #1f2633;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    color: #c9d1d9;
  }
  .cta-box {
    margin-top: 32px;
    padding: 20px 22px;
    background: linear-gradient(135deg, rgba(88, 166, 255, 0.08), rgba(248, 81, 73, 0.06));
    border: 1px solid var(--border);
    border-radius: 10px;
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
  }
  .cta-box h2 { margin: 0 0 4px; font-size: 16px; }
  .cta-box p { margin: 0; font-size: 13px; color: var(--muted); max-width: 600px; }
  .cta-actions { display: flex; gap: 10px; flex-wrap: wrap; }
  .btn {
    display: inline-block;
    padding: 9px 14px;
    border-radius: 7px;
    font-size: 13px;
    font-weight: 600;
    text-decoration: none;
  }
  .btn-primary { background: var(--accent); color: #0b0e14; }
  .btn-secondary { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }
  footer { margin-top: 28px; text-align: center; color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>PayProof Deterministic Billing &amp; RLS Audit</h1>
      <p class="subtitle">
        PayProof v{{ report.version }} &middot; Generated {{ report.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC') }}
        {% if report.demo_mode %}&middot; <strong>Local Demo Target</strong>{% endif %}
      </p>
    </div>
    <div class="score-box">
      <div class="score-val">{{ report.passed_count }} / {{ report.total_count }}</div>
      <div class="score-label">
        {% if report.failed_count == 0 %}All Evals Passed{% else %}{{ report.failed_count }} Critical Risks Found{% endif %}
      </div>
    </div>
  </header>

  <section class="meta-grid">
    <div class="meta-card">
      <div class="k">Target Stripe Webhook</div>
      <div class="v">{{ report.target_webhook }}</div>
    </div>
    <div class="meta-card">
      <div class="k">Target Supabase Project</div>
      <div class="v">{{ report.target_supabase }}</div>
    </div>
    <div class="meta-card">
      <div class="k">Audited Table</div>
      <div class="v">public.{{ report.target_table }}</div>
    </div>
  </section>

  {% for r in report.results %}
  <article class="eval-card {{ r.status.value | lower }}">
    <div class="eval-head">
      <div class="eval-title">
        <span class="badge {{ r.status.value }}">{{ r.status.value }}</span>
        <span>{{ r.id }} &mdash; {{ r.name }}</span>
      </div>
      <span class="duration">{{ r.duration_ms }}ms</span>
    </div>
    <div class="eval-body">
      <p class="summary {{ r.status.value }}">{{ r.summary }}</p>
      {% if r.evidence %}
      <ul class="evidence-list">
        {% for item in r.evidence %}
        <li>{{ item }}</li>
        {% endfor %}
      </ul>
      {% endif %}
      {% if r.fix_snippet %}
      <div class="remediation">
        <div class="rem-head">
          <span class="rem-title">Copyable Fix Snippet ({{ r.id }})</span>
          <button class="copy-btn" onclick="copySnippet('fix-{{ r.id }}', this)">Copy</button>
        </div>
        <pre id="fix-{{ r.id }}"><code>{{ r.fix_snippet }}</code></pre>
      </div>
      {% endif %}
    </div>
  </article>
  {% endfor %}

  <section class="cta-box">
    <div>
      <h2>Ship billing &amp; RLS changes with deterministic confidence</h2>
      <p>
        <strong>PayProof Pro ($29/mo)</strong> adds GitHub Actions PR gates &amp; continuous staging drift checks.
        Hit a critical red finding before launch? Book our <strong>48-Hour Emergency Fix &amp; Regression Pack ($399 flat)</strong>.
      </p>
    </div>
    <div class="cta-actions">
      <a class="btn btn-primary" href="{{ report.pro_url }}" target="_blank" rel="noopener noreferrer">PayProof Pro Monitoring</a>
      <a class="btn btn-secondary" href="{{ report.emergency_fix_url }}" target="_blank" rel="noopener noreferrer">Book 48h Emergency Fix ($399)</a>
    </div>
  </section>

  <footer>
    Generated by PayProof v{{ report.version }} &mdash; Deterministic Chaos &amp; Security Evals for Stripe + Supabase.
  </footer>
</div>
<script>
function copySnippet(id, btn) {
  const el = document.getElementById(id);
  if (!el) return;
  navigator.clipboard.writeText(el.innerText).then(() => {
    const prev = btn.innerText;
    btn.innerText = 'Copied!';
    setTimeout(() => { btn.innerText = prev; }, 1400);
  });
}
</script>
</body>
</html>
"""
)


def write_html_report(report: EvalSuiteReport, output_path: Path) -> Path:
    """Render and write a self-contained single-page dark-mode HTML audit report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(_HTML_TEMPLATE.render(report=report), encoding="utf-8")
    return output_path
