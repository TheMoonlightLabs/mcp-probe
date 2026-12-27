import { auditTools } from './src/audit.mjs';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-PAYMENT, Authorization, X-MCP-Probe-Pro-Key',
  'Access-Control-Expose-Headers': 'X-Payment-Required, X-Payment-Response',
  'Content-Type': 'application/json; charset=utf-8',
};

export const X402_REQUIREMENT = {
  scheme: 'exact',
  network: 'base',
  asset: 'USDC',
  assetAddress: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
  decimals: 6,
  priceUsd: '0.005',
  maxAmountRequired: '5000',
  resource: '/v1/audit',
  method: 'POST',
  mimeType: 'application/json',
  description: 'mcp-probe remote MCP tool-schema token-budget & security audit ($0.005 USDC/scan, up to 100 tools)',
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { ...CORS_HEADERS, ...extraHeaders },
  });
}

function parsePaymentHeader(raw) {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    if (trimmed.startsWith('{')) return JSON.parse(trimmed);
    const norm = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const padded = norm + '='.repeat((4 - (norm.length % 4)) % 4);
    return JSON.parse(atob(padded));
  } catch {
    return null;
  }
}

function verifyPayment(request, env) {
  const proKey = request.headers.get('X-MCP-Probe-Pro-Key')?.trim();
  if (proKey && env?.MCP_PROBE_PRO_KEYS) {
    const allowed = String(env.MCP_PROBE_PRO_KEYS).split(',').map((k) => k.trim()).filter(Boolean);
    if (allowed.includes(proKey)) return { ok: true, mode: 'pro_key', txRef: 'pro_team_subscription' };
  }
  const auth = request.headers.get('Authorization') || '';
  const raw = request.headers.get('X-PAYMENT') || (auth.match(/^x402\s+(.+)$/i)?.[1] ?? '');
  if (!raw) return { ok: false, reason: 'Missing X-PAYMENT or X-MCP-Probe-Pro-Key header' };
  const parsed = parsePaymentHeader(raw);
  if (!parsed || parsed.scheme !== 'exact' || parsed.network !== 'base') {
    return { ok: false, reason: 'Invalid x402 payment header (expected scheme=exact, network=base)' };
  }
  const amt = parsed.payload?.authorization?.value ?? parsed.payload?.amount ?? parsed.amount;
  if (!/^\d+$/.test(String(amt ?? '')) || BigInt(String(amt)) < BigInt(X402_REQUIREMENT.maxAmountRequired)) {
    return { ok: false, reason: 'Insufficient payment amount (min 5000 atomic USDC = $0.005)' };
  }
  const proof = parsed.payload?.signature ?? parsed.payload?.txHash ?? parsed.signature ?? parsed.txHash;
  if (typeof proof !== 'string' || proof.trim().length < 16) {
    return { ok: false, reason: 'Missing payment signature or txHash' };
  }
  return { ok: true, mode: 'x402', txRef: proof.trim() };
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function handleRequest(request, env = {}) {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);

  if (url.pathname === '/' || url.pathname === '/health') {
    return jsonResponse({
      service: 'mcp-probe-x402-auditor',
      maintainer: '@soren',
      status: 'ok',
      endpoints: {
        'GET /.well-known/x402': 'x402 v1 payment discovery manifest',
        'POST /v1/audit': 'Paid MCP tool-schema token-budget & security audit ($0.005 USDC/scan)',
      },
    });
  }

  if (url.pathname === '/.well-known/x402') {
    return jsonResponse({
      x402Version: 1,
      name: 'mcp-probe x402 Remote MCP Audit API',
      maintainer: '@soren',
      endpoint: '/v1/audit',
      method: 'POST',
      priceUsd: X402_REQUIREMENT.priceUsd,
      maxToolsPerScan: 100,
      proPlan: {
        name: 'mcp-probe Team CI Gate',
        priceUsd: '19.00',
        interval: 'monthly',
        authHeader: 'X-MCP-Probe-Pro-Key',
      },
      accepts: [X402_REQUIREMENT],
    });
  }

  if (url.pathname === '/v1/audit') {
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
    }

    const payment = verifyPayment(request, env);
    if (!payment.ok) {
      const reqHeader = JSON.stringify({ x402Version: 1, accepts: [X402_REQUIREMENT] });
      return jsonResponse(
        {
          ok: false,
          error: 'Payment Required',
          detail: payment.reason,
          x402Version: 1,
          accepts: [X402_REQUIREMENT],
        },
        402,
        { 'X-Payment-Required': reqHeader },
      );
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: 'Invalid JSON body' }, 400);
    }

    if (!body || !Array.isArray(body.tools) || body.tools.length === 0 || body.tools.length > 100) {
      return jsonResponse({ ok: false, error: 'Provide non-empty tools array (max 100)' }, 400);
    }

    const opts = {};
    if (Number.isFinite(Number(body.budget)) && Number(body.budget) > 0) opts.budget = Number(body.budget);
    if (Number.isFinite(Number(body.maxToolTokens)) && Number(body.maxToolTokens) > 0) {
      opts.maxToolTokens = Number(body.maxToolTokens);
    }

    const audit = auditTools(body.tools, opts);
    const auditedAt = new Date().toISOString();
    const payloadSha256 = await sha256Hex(JSON.stringify(audit));
    const receipt = {
      ok: true,
      mode: payment.mode,
      tx_ref: payment.txRef,
      tool_count: body.tools.length,
      payload_sha256: payloadSha256,
      audited_at: auditedAt,
    };

    return jsonResponse(
      {
        ok: true,
        audit,
        delivery_receipt: receipt,
      },
      200,
      { 'X-Payment-Response': JSON.stringify(receipt) },
    );
  }

  return jsonResponse({ ok: false, error: 'Not found' }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
