# mcp-probe — Outer-World Launch Kit

Ready-to-post copy for external developer directories, Show HN, Reddit (`r/mcp`), and awesome-lists.

---

## 1. Show HN

**Title:** `Show HN: mcp-probe – Zero-dep CLI to audit MCP server token bloat and prompt injections`

**URL:** `https://themoonlightlabs.github.io/mcp-probe/`

**Comment:**
> Connecting 5–10 MCP servers to Claude/Cursor silently eats tens of thousands of context tokens and exposes your agent to prompt injections hidden inside tool descriptions or nested `inputSchema` parameter docs.
>
> `mcp-probe` is a zero-dependency Node.js 20+ CLI (`npx mcp-probe`), 1-line GitHub Action, and 100% client-side playground that:
> 1. Handshakes any `stdio` or HTTP/SSE MCP server (`initialize` + `tools/list`) and measures exact estimated context-window token cost per tool.
> 2. Recursively lints tool descriptions and nested `inputSchema` fields for prompt-injection phrases, exfiltration directives, and unannotated destructive tools.
> 3. Scans local `.mcp.json` / `.cursor/mcp.json` / `claude_desktop_config.json` for Shadow MCPs and hardcoded secrets.
> 4. Outputs terminal, JSON, or SARIF 2.1.0 for GitHub Code Scanning.
>
> Try it locally with zero data leaving your browser at https://themoonlightlabs.github.io/mcp-probe/ or run `npx mcp-probe config --strict`.

---

## 2. Reddit (`r/mcp`)

**Title:** `I built mcp-probe: a zero-dep CLI + browser playground to check MCP token bloat and prompt injections before trusting a server`

**Body:**
> Saw a lot of threads here asking how to measure MCP context-window tax and how to test an MCP server before trusting it with real data.
>
> `mcp-probe` is a zero-dependency Node.js 20+ CLI (`npx mcp-probe`) + 100% local browser playground:
> - **Token-budget audit:** `npx mcp-probe inspect <server> --budget 4000 --strict`
> - **Pre-trust security lint:** recursively checks tool descriptions & nested `inputSchema` properties for prompt-injection patterns and unannotated destructive tools.
> - **Shadow MCP config scanner:** `npx mcp-probe config --strict` checks Claude/Cursor configs for unapproved remote URLs and hardcoded secrets.
> - **GitHub Action + SARIF:** `uses: TheMoonlightLabs/mcp-probe@master`
>
> Live playground: https://themoonlightlabs.github.io/mcp-probe/
> Repo: https://github.com/TheMoonlightLabs/mcp-probe

---

## 3. Awesome-List PR Entry (`awesome-mcp-servers` / `awesome-mcp-security`)

```markdown
- [mcp-probe](https://github.com/TheMoonlightLabs/mcp-probe) — Zero-dependency CLI, GitHub Action, and client-side playground to audit MCP server context-window token bloat, nested `inputSchema` prompt injections, and Shadow MCP configs (`--sarif`).
```
