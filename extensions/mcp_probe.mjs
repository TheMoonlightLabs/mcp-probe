import { Type } from '@sinclair/typebox';
import { auditTools, auditConfigObject } from '../src/audit.mjs';
import { probeStdioServer, probeHttpServer } from '../src/probe.mjs';

export default function (pi) {
  pi.registerTool({
    name: 'mcp_probe_audit',
    label: 'MCP Probe Audit',
    description: 'Audit an MCP server (stdio command or HTTP URL) or local mcp.json config for token bloat, nested inputSchema prompt injections, and Shadow MCPs.',
    parameters: Type.Object({
      mode: Type.Union([Type.Literal('inspect'), Type.Literal('config')]),
      target: Type.String({ description: 'HTTP URL, stdio command, or JSON config string' }),
      budget: Type.Optional(Type.Number({ description: 'Max token budget (default 4000)' })),
    }),
    async execute(_id, params) {
      if (params.mode === 'config') {
        const cfg = JSON.parse(params.target);
        const res = auditConfigObject(cfg, 'inline-config');
        return { content: [{ type: 'text', text: JSON.stringify(res, null, 2) }], details: res };
      }
      const isUrl = /^https?:\/\//i.test(params.target);
      const probe = isUrl
        ? await probeHttpServer(params.target)
        : await probeStdioServer(params.target.split(' ')[0], params.target.split(' ').slice(1));
      const audit = auditTools(probe.tools, { budget: params.budget ?? 4000 });
      return { content: [{ type: 'text', text: JSON.stringify({ probe, audit }, null, 2) }], details: { probe, audit } };
    },
  });
}
