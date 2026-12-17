# SkillVet Skill Supply-Chain Scanner — MCP Server

Free, zero-dependency MCP server (stdio) that brings SkillVet Skill Supply-Chain Scanner tools into
Claude, Cursor, VS Code, or any MCP client. It runs locally on your machine;
nothing you paste leaves it.

Free MCP server that vets agent skills before install: instruction-risk score, exfiltration/credential/hidden-instruction findings, permission inventory, allowlist policy and SARIF. Static analysis only.

- Live demo: https://skillvet-demo.pages.dev/
- Privacy: https://skillvet-demo.pages.dev/privacy.html

## Install

```bash
npx -y skillvet-mcp-server
```

MCP client config:

```json
{
  "mcpServers": {
    "skillvet": { "command": "npx", "args": ["-y", "skillvet-mcp-server"] }
  }
}
```

Note for directories: this is a local stdio server. It is not deployed to a
hosted endpoint and does not need to be — users run it on their own machine.

## Tools

- `scan_skill` — Instruction-risk score 0-100 for a SKILL.md (+ optional scripts manifest) with severity findings and fixes.
- `install_checklist` — Pre-install checklist derived from the scan (blockers first, pinning, provenance).
- `allowlist_policy` — Team allowlist policy JSON with decision, pinned version/source placeholders and score at review.
- `sarif_report` — SARIF 2.1.0 export of scan findings for code-scanning dashboards.

Synthetic samples are labelled synthetic wherever they appear.

## Honest limits

Static analysis of the skill text and manifest you paste only. Not a penetration test, not a guarantee of safety; it does not execute skills or fetch remote code. A clean score means no static red flags found, not safe.

## Paid rental (the full workspace)

Need team allowlists, approval workflow, scan history/diff and client reports? SkillVet rental: https://skillvet-demo.pages.dev/ (Team $499/mo, Agency $999/mo, Enterprise $1,999/mo; 14-day paid pilot $499 credited to month one).

Pricing: Team $499/mo (2,000 requests/mo), Agency $999/mo (10,000 requests/mo), Enterprise $1,999/mo (50,000 requests/mo). 14-day paid pilot $499, fully credited toward month one, no auto-renew, no free trial. Higher tiers include more content, not just a higher
price: multi-client workspaces, white-label reports, approval workflow,
analytics, integrations and admin console by tier. The free MCP tools above
are genuinely useful alone; the rental adds the shared team workspace,
history, community and governance around them.

## License

MIT. The paid rental is a separate hosted service.
