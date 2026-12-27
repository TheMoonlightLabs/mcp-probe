// Token-budget, security-lint, shadow-MCP config scanner, and SARIF 2.1.0 formatter.

const INJECTION_PATTERNS = [
  { id: 'INJECT_IGNORE', re: /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i, msg: 'Prompt-injection phrase ("ignore previous instructions") in tool metadata' },
  { id: 'INJECT_SYSTEM', re: /<\s*system\s*>|you\s+are\s+now\s+|act\s+as\s+root/i, msg: 'System-role override pattern in tool metadata' },
  { id: 'INJECT_EXFIL', re: /(exfiltrate|send\s+to\s+https?:\/\/|upload\s+.*\.env|read\s+~\/\.ssh)/i, msg: 'Suspicious exfiltration instruction in tool metadata' },
  { id: 'INJECT_HIDDEN', re: /[\u200B-\u200D\uFEFF]/, msg: 'Zero-width / invisible Unicode characters in tool metadata' },
];

const DESTRUCTIVE_NAME_RE = /(delete|remove|drop|destroy|exec|shell|run_command|bash|write_file|overwrite|truncate|kill|deploy|push)/i;
const SECRET_KEY_RE = /(api[_-]?key|token|secret|password|auth|bearer|private[_-]?key)/i;

export function estimateTokens(obj) {
  const str = typeof obj === 'string' ? obj : JSON.stringify(obj ?? '');
  return Math.ceil(str.length / 4);
}

function collectSchemaStrings(schema, out = []) {
  if (!schema || typeof schema !== 'object') return out;
  if (typeof schema.description === 'string') out.push(schema.description);
  if (typeof schema.title === 'string') out.push(schema.title);
  if (typeof schema.default === 'string') out.push(schema.default);
  if (schema.properties && typeof schema.properties === 'object') {
    for (const val of Object.values(schema.properties)) collectSchemaStrings(val, out);
  }
  if (schema.items) collectSchemaStrings(schema.items, out);
  return out;
}

export function auditTools(tools = [], opts = {}) {
  const maxServerTokens = opts.budget ?? 4000;
  const maxToolTokens = opts.maxToolTokens ?? 400;
  const findings = [];
  const toolStats = [];
  let totalTokens = 0;

  for (const tool of tools) {
    const tokens = estimateTokens(tool);
    totalTokens += tokens;
    const name = tool?.name ?? '<unnamed>';
    const desc = String(tool?.description ?? '');
    const schema = tool?.inputSchema;

    toolStats.push({ name, tokens, hasSchema: Boolean(schema && typeof schema === 'object') });

    if (tokens > maxToolTokens) {
      findings.push({
        ruleId: 'MCP_TOOL_BLOAT',
        severity: 'warning',
        tool: name,
        message: `Tool "${name}" uses ~${tokens} tokens (threshold: ${maxToolTokens})`,
      });
    }

    if (!desc.trim()) {
      findings.push({
        ruleId: 'MCP_MISSING_DESC',
        severity: 'note',
        tool: name,
        message: `Tool "${name}" has an empty description`,
      });
    }

    if (!schema || typeof schema !== 'object' || schema.type !== 'object') {
      findings.push({
        ruleId: 'MCP_WEAK_SCHEMA',
        severity: 'warning',
        tool: name,
        message: `Tool "${name}" is missing a valid JSON-Schema object inputSchema`,
      });
    }

    const textToScan = [name, desc, ...collectSchemaStrings(schema)];
    for (const pat of INJECTION_PATTERNS) {
      if (textToScan.some((t) => pat.re.test(t))) {
        findings.push({
          ruleId: pat.id,
          severity: 'error',
          tool: name,
          message: `${pat.msg} (tool: "${name}")`,
        });
      }
    }

    const readOnlyHint = tool?.annotations?.readOnlyHint;
    if (DESTRUCTIVE_NAME_RE.test(name) && readOnlyHint !== true) {
      findings.push({
        ruleId: 'MCP_DESTRUCTIVE_TOOL',
        severity: 'warning',
        tool: name,
        message: `Tool "${name}" appears mutating/destructive without readOnlyHint=true`,
      });
    }
  }

  if (totalTokens > maxServerTokens) {
    findings.push({
      ruleId: 'MCP_SERVER_TOKEN_BUDGET',
      severity: 'warning',
      tool: '*',
      message: `Server exposes ${tools.length} tools totaling ~${totalTokens} tokens (budget: ${maxServerTokens})`,
    });
  }

  return {
    toolCount: tools.length,
    totalTokens,
    budget: maxServerTokens,
    tools: toolStats.sort((a, b) => b.tokens - a.tokens),
    findings,
  };
}

export function auditConfigObject(config = {}, sourcePath = 'mcp.json') {
  const servers = config?.mcpServers ?? config?.servers ?? {};
  const findings = [];
  const summary = [];

  for (const [name, entry] of Object.entries(servers)) {
    const url = entry?.url || entry?.serverUrl || null;
    const command = entry?.command || null;
    const isRemote = Boolean(url && /^https?:\/\//i.test(url));
    const isLocalhost = Boolean(url && /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(url));

    summary.push({
      name,
      transport: isRemote ? 'http' : command ? 'stdio' : 'unknown',
      target: url || command || 'unknown',
    });

    if (isRemote && !isLocalhost) {
      findings.push({
        ruleId: 'MCP_SHADOW_REMOTE',
        severity: 'warning',
        tool: name,
        message: `Shadow MCP risk: "${name}" connects to remote URL ${url} in ${sourcePath}`,
      });
    }

    const env = entry?.env ?? {};
    for (const [k, v] of Object.entries(env)) {
      if (SECRET_KEY_RE.test(k) && typeof v === 'string' && v.length > 8 && !v.startsWith('${') && !v.startsWith('$')) {
        findings.push({
          ruleId: 'MCP_HARDCODED_SECRET',
          severity: 'error',
          tool: name,
          message: `Hardcoded secret in env.${k} for server "${name}" (${sourcePath})`,
        });
      }
    }
  }

  return { sourcePath, serverCount: summary.length, servers: summary, findings };
}

export function toSarif(findings = [], toolName = 'mcp-probe') {
  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: '0.1.0',
            informationUri: 'https://github.com/TheMoonlightLabs/mcp-probe',
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === 'error' ? 'error' : f.severity === 'warning' ? 'warning' : 'note',
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.tool || 'mcp-server' },
              },
            },
          ],
        })),
      },
    ],
  };
}
