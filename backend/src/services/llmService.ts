
import * as http from 'http';

const OLLAMA_URL = process.env.OLLAMA_URL;

export function isAvailable(): boolean {
  return Boolean(OLLAMA_URL);
}

export async function listModels(): Promise<string[]> {
  if (!OLLAMA_URL) return [];
  try {
    const url = new URL('/api/tags', OLLAMA_URL);
    const data = await fetchJson(url.toString());
    return ((data as any).models || []).map((m: any) => m.name).filter(Boolean);
  } catch {
    return [];
  }
}

export async function streamAnalysis(
  prompt: string,
  model: string,
  res: import('express').Response
): Promise<void> {
  if (!OLLAMA_URL) {
    res.status(503).json({ error: 'OLLAMA_URL not configured' });
    return;
  }

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  const keepAlive = setInterval(() => {
    try { res.write(': ping\n\n'); } catch (_e) {}
  }, 5000);

  const ollamaUrl = new URL('/api/generate', OLLAMA_URL);
  // Thinking models (qwen3.x) otherwise emit a long hidden reasoning trace in a separate
  // `thinking` field we don't forward → the chat looked frozen on CPU. think:false is the
  // API switch (recent Ollama); the `/no_think` prompt token is the qwen-native fallback.
  const body = JSON.stringify({ model, prompt: `${prompt} /no_think`, stream: true, think: false });

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: ollamaUrl.hostname,
        port: parseInt(ollamaUrl.port) || 11434,
        path: ollamaUrl.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
        },
      },
      (ollamaRes) => {
        ollamaRes.on('data', (chunk: Buffer) => {
          const lines = chunk.toString().split('\n').filter(Boolean);
          for (const line of lines) {
            try {
              const j = JSON.parse(line);
              if (j.response) res.write(`data: ${JSON.stringify({ response: j.response })}\n\n`);
              if (j.done) { res.write('data: [DONE]\n\n'); }
            } catch (_e) {}
          }
        });
        ollamaRes.on('end', () => {
          clearInterval(keepAlive);
          res.end();
          resolve();
        });
        ollamaRes.on('error', (err) => {
          clearInterval(keepAlive);
          reject(err);
        });
      }
    );
    req.on('error', (err) => {
      clearInterval(keepAlive);
      res.write(`data: ${JSON.stringify({ error: `Ollama unreachable: ${err.message}` })}\n\n`);
      res.end();
      reject(err);
    });
    req.write(body);
    req.end();
  });
}

export async function pullModel(
  model: string,
  res: import('express').Response
): Promise<boolean> {
  if (!OLLAMA_URL) {
    res.status(503).json({ error: 'OLLAMA_URL not configured' });
    return false;
  }

  const ollamaUrl = new URL('/api/pull', OLLAMA_URL);
  const body = JSON.stringify({ model, stream: true });

  return new Promise<boolean>((resolve) => {
    let settled = false;
    let success = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      resolve(ok);
    };

    const req = http.request(
      {
        hostname: ollamaUrl.hostname,
        port: parseInt(ollamaUrl.port) || 11434,
        path: ollamaUrl.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
        },
      },
      (ollamaRes) => {
        if (settled) { ollamaRes.resume(); return; }
        if (ollamaRes.statusCode !== 200) {
          ollamaRes.resume();
          if (!res.headersSent) res.status(502).json({ error: 'Ollama a refusé la requête' });
          else res.end();
          finish(false);
          return;
        }
        res.setHeader('Content-Type', 'text/event-stream');
        res.setHeader('Cache-Control', 'no-cache');
        res.setHeader('Connection', 'keep-alive');
        res.flushHeaders?.();

        let pending = '';
        const handleLine = (line: string) => {
          if (!line) return;
          try {
            const j = JSON.parse(line);
            if (j && typeof j === 'object' && j.error) {
              res.write(`data: ${JSON.stringify({ error: 'Échec du téléchargement' })}\n\n`);
              return;
            }
            res.write(`data: ${JSON.stringify(j)}\n\n`);
            if (j.status === 'success') {
              success = true;
              res.write('data: [DONE]\n\n');
            }
          } catch (_e) {}
        };

        ollamaRes.on('data', (chunk: Buffer) => {
          pending += chunk.toString();
          const lines = pending.split('\n');
          pending = lines.pop() ?? '';
          lines.forEach(handleLine);
        });
        ollamaRes.on('end', () => {
          handleLine(pending.trim());
          res.end();
          finish(success);
        });
        ollamaRes.on('error', () => { res.end(); finish(false); });
        ollamaRes.on('aborted', () => { res.end(); finish(false); });
      }
    );
    req.on('error', () => {
      if (settled) return;
      if (!res.headersSent) res.status(502).json({ error: 'Ollama injoignable' });
      else res.end();
      finish(false);
    });
    res.on('close', () => {
      if (settled) return;
      req.destroy();
      finish(false);
    });
    req.write(body);
    req.end();
  });
}

export async function deleteModel(model: string): Promise<void> {
  if (!OLLAMA_URL) return;
  const ollamaUrl = new URL('/api/delete', OLLAMA_URL);
  const body = JSON.stringify({ model });
  await new Promise<void>((resolve, reject) => {
    const req = http.request(
      {
        hostname: ollamaUrl.hostname,
        port: parseInt(ollamaUrl.port) || 11434,
        path: ollamaUrl.pathname,
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
      },
      (ollamaRes) => {
        ollamaRes.resume();
        ollamaRes.on('end', () => {
          const status = ollamaRes.statusCode || 0;
          if (status >= 200 && status < 300) resolve();
          else reject(Object.assign(new Error('ollama_delete_failed'), { statusCode: status }));
        });
        ollamaRes.on('error', () => reject(new Error('ollama_delete_failed')));
      }
    );
    req.on('error', () => reject(new Error('ollama_unreachable')));
    req.write(body);
    req.end();
  });
}

function fetchJson(url: string): Promise<unknown> {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let data = '';
      res.on('data', (c: string) => { data += c; });
      res.on('end', () => { try { resolve(JSON.parse(data)); } catch { reject(new Error('Invalid JSON')); } });
    }).on('error', reject);
  });
}
