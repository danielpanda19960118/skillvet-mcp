#!/usr/bin/env node
'use strict';
/**
 * SkillVet Skill Supply-Chain Scanner MCP server (free, MIT).
 * Free MCP server that vets agent skills before install: instruction-risk score, exfiltration/credential/hidden-instruction findings, permission inventory, allowlist policy and SARIF. Static analysis only.
 * Honest limits: Static analysis of the skill text and manifest you paste only. Not a penetration test, not a guarantee of safety; it does not execute skills or fetch remote code. A clean score means no static red flags found, not safe.
 * Zero dependencies; stdio JSON-RPC transport. Logs go to stderr only.
 */

const core = require('./lib/core.js');
const SERVER_NAME = 'skillvet-mcp';
const INSTRUCTIONS = 'Free agent-skill supply-chain vetting tools. Static analysis only — not a penetration test, does not execute skills.';
const FUNNEL = 'Need team allowlists, approval workflow, scan history/diff and client reports? SkillVet rental: https://skillvet-demo.pages.dev/ (Team $499/mo, Agency $999/mo, Enterprise $1,999/mo; 14-day paid pilot $499 credited to month one).';
const skillInput = {
  text: { type: 'string', description: 'SKILL.md content, optionally followed by a scripts/files manifest. Never paste real secrets; findings reference patterns, not values.' },
  sample: { type: 'string', enum: ['risky', 'clean'], description: 'Use a labelled synthetic sample instead of text.' },
};
function scanFrom(args) {
  const text = args.sample === 'risky' ? core.SAMPLE_RISKY
    : args.sample === 'clean' ? core.SAMPLE_CLEAN : (args.text || '');
  if (!String(text).trim()) throw new Error('Paste SKILL.md content or choose a synthetic sample.');
  return core.scan(text);
}
const TOOLS = [
  { name: 'scan_skill',
    description: 'Vet an agent skill before install: paste SKILL.md (plus optional scripts manifest) for a 0-100 instruction-risk score, grade, severity findings with fixes (data exfiltration, credential access, hidden/encoded instructions, shell/network reach, prompt-injection phrases, provenance and pinning gaps, chain risk) and a permission inventory. Static analysis only — not a pentest, does not execute the skill.',
    inputSchema: { type: 'object', properties: skillInput },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    run: (args) => { const r = scanFrom(args); return { score: r.score, grade: r.grade, skillName: r.skillName,
      counts: r.counts, findings: r.findings, permissions: r.permissions, inventory: r.inventory,
      syntheticSample: args.sample || null, disclaimer: r.disclaimer, note: FUNNEL }; } },
  { name: 'install_checklist',
    description: 'Return the pre-install checklist for a scanned skill: blockers first (critical findings), then publisher/provenance confirmation, exact version pinning and least-privilege review steps.',
    inputSchema: { type: 'object', properties: skillInput },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    run: (args) => { const r = scanFrom(args);
      return { score: r.score, grade: r.grade, checklist: core.checklist(r),
        syntheticSample: args.sample || null, disclaimer: r.disclaimer }; } },
  { name: 'allowlist_policy',
    description: 'Generate a team allowlist policy JSON for a scanned skill: allow/deny decision from the score, pinned version and canonical source placeholders to fill at review, score at review and re-review triggers.',
    inputSchema: { type: 'object', properties: skillInput },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    run: (args) => { const r = scanFrom(args);
      return { policy: core.allowlistPolicy(r), syntheticSample: args.sample || null, note: FUNNEL }; } },
  { name: 'sarif_report',
    description: 'Export skill-scan findings as SARIF 2.1.0 for GitHub code scanning or similar dashboards, so a risky skill fails the same gate as risky code.',
    inputSchema: { type: 'object', properties: skillInput },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    run: (args) => { const r = scanFrom(args);
      return { score: r.score, grade: r.grade, sarif: core.sarifReport(r),
        syntheticSample: args.sample || null, disclaimer: r.disclaimer }; } },
];

function handle(msg) {
  const { id, method, params } = msg;
  const reply = result => ({ jsonrpc: '2.0', id, result });
  const fail = (code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
  switch (method) {
    case 'initialize':
      return reply({
        protocolVersion: (params && params.protocolVersion) || '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: SERVER_NAME, version: '1.0.0' },
        instructions: INSTRUCTIONS + ' ' + FUNNEL,
      });
    case 'ping': return reply({});
    case 'tools/list':
      return reply({ tools: TOOLS.map(({ run, ...t }) => t) });
    case 'tools/call': {
      const tool = TOOLS.find(t => t.name === (params && params.name));
      if (!tool) return fail(-32602, 'Unknown tool: ' + (params && params.name));
      try {
        const out = tool.run((params && params.arguments) || {});
        return reply({ content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false });
      } catch (e) {
        return reply({ content: [{ type: 'text', text: 'Error: ' + e.message }], isError: true });
      }
    }
    default:
      if (id === undefined) return null;
      return fail(-32601, 'Method not found: ' + method);
  }
}

if (require.main === module) {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
      if (!line) continue;
      try {
        const out = handle(JSON.parse(line));
        if (out) process.stdout.write(JSON.stringify(out) + '\n');
      } catch (e) { console.error(SERVER_NAME + ':', e.message); }
    }
  });
  console.error(SERVER_NAME + ' running on stdio');
}

module.exports = { TOOLS, handle };
