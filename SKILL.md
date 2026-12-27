---
name: mcp-probe
description: Inspect stdio/HTTP MCP servers, audit context-window token bloat, lint tool-description prompt injections, and scan local MCP configs for Shadow MCPs.
---

# mcp-probe

Zero-dependency Node.js 20+ CLI & 1-line GitHub Action (`uses: TheMoonlightLabs/mcp-probe@master`).

## Quick Commands

```bash
# Inspect a stdio MCP server
npx mcp-probe inspect npx -y @modelcontextprotocol/server-memory

# Inspect a remote HTTP/SSE MCP server with strict CI gate + SARIF
npx mcp-probe inspect https://mcp.example.com/sse --budget 3000 --strict --sarif > mcp.sarif

# Scan local Claude/Cursor MCP configs for Shadow MCPs & hardcoded secrets
npx mcp-probe config --strict
```
