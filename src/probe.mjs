// Zero-dependency MCP JSON-RPC 2.0 client (stdio + HTTP/SSE) with strict timeouts.
import { spawn } from 'node:child_process';

export async function probeStdioServer(command, args = [], opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 8000;
  const start = Date.now();

  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, ...(opts.env ?? {}) },
    });

    let buffer = '';
    let stderr = '';
    const pending = new Map();
    let nextId = 1;
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      reject(new Error(`MCP stdio probe timed out after ${timeoutMs}ms${stderr ? ` (stderr: ${stderr.slice(0, 200)})` : ''}`));
    }, timeoutMs);

    const send = (method, params = {}) => {
      const id = nextId++;
      const msg = JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n';
      child.stdin.write(msg);
      return new Promise((res, rej) => pending.set(id, { res, rej }));
    };

    const notify = (method, params = {}) => {
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
    };

    child.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
    });

    child.stdout.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let idx;
      while ((idx = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line);
          if (msg.id != null && pending.has(msg.id)) {
            const { res, rej } = pending.get(msg.id);
            pending.delete(msg.id);
            if (msg.error) rej(new Error(msg.error.message || JSON.stringify(msg.error)));
            else res(msg.result);
          }
        } catch {
          // Ignore non-JSON-RPC stdout noise
        }
      }
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    (async () => {
      try {
        const init = await send('initialize', {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'mcp-probe', version: '0.1.0' },
        });
        notify('notifications/initialized', {});
        const toolsRes = await send('tools/list', {}).catch(() => ({ tools: [] }));
        const resourcesRes = await send('resources/list', {}).catch(() => ({ resources: [] }));
        const promptsRes = await send('prompts/list', {}).catch(() => ({ prompts: [] }));

        if (!settled) {
          settled = true;
          clearTimeout(timer);
          child.kill('SIGTERM');
          resolve({
            transport: 'stdio',
            latencyMs: Date.now() - start,
            serverInfo: init?.serverInfo ?? null,
            protocolVersion: init?.protocolVersion ?? null,
            tools: toolsRes?.tools ?? [],
            resources: resourcesRes?.resources ?? [],
            prompts: promptsRes?.prompts ?? [],
          });
        }
      } catch (err) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          child.kill('SIGKILL');
          reject(err);
        }
      }
    })();
  });
}

export async function probeHttpServer(url, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 8000;
  const start = Date.now();
  const headers = {
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    ...(opts.headers ?? {}),
  };

  const rpc = async (method, params = {}, id = 1) => {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers,
        body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
        signal: controller.signal,
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
      const text = await res.text();
      // Handle SSE or plain JSON
      const jsonLine = text.startsWith('data:')
        ? text.split('\n').find((l) => l.startsWith('data:'))?.slice(5).trim()
        : text;
      const parsed = JSON.parse(jsonLine || '{}');
      if (parsed.error) throw new Error(parsed.error.message || JSON.stringify(parsed.error));
      return parsed.result;
    } finally {
      clearTimeout(t);
    }
  };

  const init = await rpc('initialize', {
    protocolVersion: '2024-11-05',
    capabilities: {},
    clientInfo: { name: 'mcp-probe', version: '0.1.0' },
  }, 1);
  const toolsRes = await rpc('tools/list', {}, 2).catch(() => ({ tools: [] }));
  const resourcesRes = await rpc('resources/list', {}, 3).catch(() => ({ resources: [] }));
  const promptsRes = await rpc('prompts/list', {}, 4).catch(() => ({ prompts: [] }));

  return {
    transport: 'http',
    latencyMs: Date.now() - start,
    serverInfo: init?.serverInfo ?? null,
    protocolVersion: init?.protocolVersion ?? null,
    tools: toolsRes?.tools ?? [],
    resources: resourcesRes?.resources ?? [],
    prompts: promptsRes?.prompts ?? [],
  };
}
