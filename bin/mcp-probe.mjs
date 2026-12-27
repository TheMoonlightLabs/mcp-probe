#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { probeStdioServer, probeHttpServer } from '../src/probe.mjs';
import { auditTools, auditConfigObject, toSarif } from '../src/audit.mjs';

function parseArgs(argv) {
  const args = [];
  const flags = { json: false, sarif: false, strict: false, budget: 4000, timeout: 8000 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') flags.json = true;
    else if (a === '--sarif') flags.sarif = true;
    else if (a === '--strict') flags.strict = true;
    else if (a === '--budget' && argv[i + 1]) flags.budget = Number(argv[++i]);
    else if (a === '--timeout' && argv[i + 1]) flags.timeout = Number(argv[++i]);
    else if (a === '-h' || a === '--help') flags.help = true;
    else args.push(a);
  }
  return { args, flags };
}

function defaultConfigPaths() {
  const home = os.homedir();
  return [
    path.join(process.cwd(), '.mcp.json'),
    path.join(process.cwd(), '.cursor', 'mcp.json'),
    path.join(home, '.cursor', 'mcp.json'),
    path.join(home, '.config', 'Claude', 'claude_desktop_config.json'),
    path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
  ];
}

async function main() {
  const { args, flags } = parseArgs(process.argv.slice(2));
  if (flags.help || args.length === 0) {
    console.log(`mcp-probe v0.1.0 — MCP Server Inspector, Token-Budget & Security Linter

Usage:
  mcp-probe inspect <url-or-command> [args...]   Handshake & audit a live stdio or HTTP MCP server
  mcp-probe config [path/to/mcp.json]            Scan local Claude/Cursor MCP configs for Shadow MCPs & secrets

Flags:
  --budget <tokens>   Server token budget threshold (default: 4000)
  --timeout <ms>      Handshake timeout in ms (default: 8000)
  --json              Output structured JSON report
  --sarif             Output SARIF 2.1.0 JSON for GitHub Code Scanning
  --strict            Exit with code 1 if any warning or error is found`);
    process.exit(0);
  }

  const cmd = args[0];
  if (cmd === 'config') {
    const targets = args[1] ? [args[1]] : defaultConfigPaths().filter((p) => fs.existsSync(p));
    const reports = targets.map((p) => auditConfigObject(JSON.parse(fs.readFileSync(p, 'utf8')), p));
    const allFindings = reports.flatMap((r) => r.findings);

    if (flags.sarif) console.log(JSON.stringify(toSarif(allFindings), null, 2));
    else if (flags.json) console.log(JSON.stringify({ reports, findings: allFindings }, null, 2));
    else {
      console.log(`Scanned ${reports.length} MCP config file(s), ${allFindings.length} finding(s).`);
      for (const f of allFindings) console.log(`[${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`);
    }
    if (flags.strict && allFindings.length > 0) process.exit(1);
    return;
  }

  const target = cmd === 'inspect' ? args[1] : cmd;
  const targetArgs = cmd === 'inspect' ? args.slice(2) : args.slice(1);
  if (!target) throw new Error('Missing target URL or command');

  const isUrl = /^https?:\/\//i.test(target);
  const probe = isUrl
    ? await probeHttpServer(target, { timeoutMs: flags.timeout })
    : await probeStdioServer(target, targetArgs, { timeoutMs: flags.timeout });

  const audit = auditTools(probe.tools, { budget: flags.budget });

  if (flags.sarif) {
    console.log(JSON.stringify(toSarif(audit.findings), null, 2));
  } else if (flags.json) {
    console.log(JSON.stringify({ probe, audit }, null, 2));
  } else {
    console.log(`mcp-probe: ${probe.serverInfo?.name ?? target} (${probe.transport}, ${probe.latencyMs}ms)`);
    console.log(`Tools: ${audit.toolCount} | Est. Context Tokens: ~${audit.totalTokens} / ${audit.budget}`);
    for (const t of audit.tools.slice(0, 10)) {
      console.log(`  - ${t.name}: ~${t.tokens} tokens`);
    }
    if (audit.findings.length === 0) {
      console.log('Security & Bloat Lint: PASS (0 findings)');
    } else {
      console.log(`Findings (${audit.findings.length}):`);
      for (const f of audit.findings) console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.message}`);
    }
  }

  if (flags.strict && audit.findings.some((f) => f.severity === 'error' || f.severity === 'warning')) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`mcp-probe error: ${err.message}`);
  process.exit(2);
});
