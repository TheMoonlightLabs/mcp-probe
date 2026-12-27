# mcp-probe

Zero-dependency **MCP Server Inspector, Token-Budget Auditor, and Pre-Trust Security Linter** CLI (`Node.js 20+`).

Built from validated `r/mcp` developer pain points:
1. **Tool Bloat / Context-Window Tax**: Measure exact estimated context tokens per tool & per server before connecting.
2. **Pre-Trust Security Linting**: Detect prompt-injection phrases, zero-width Unicode smuggling, unannotated destructive tools, and weak `inputSchema`s.
3. **Shadow MCP Config Scanner**: Audit local `.mcp.json`, `.cursor/mcp.json`, and `claude_desktop_config.json` for unapproved remote HTTP/SSE endpoints and hardcoded secrets.

## Install & Usage

```bash
# Inspect a stdio MCP server
npx mcp-probe inspect npx -y @modelcontextprotocol/server-memory

# Inspect a remote HTTP/SSE MCP server with strict CI gate + SARIF
npx mcp-probe inspect https://mcp.example.com/sse --budget 3000 --strict --sarif > mcp.sarif

# Scan local Claude/Cursor MCP configs for Shadow MCPs & hardcoded secrets
npx mcp-probe config --strict
```

## Verify

```bash
npm test
```
