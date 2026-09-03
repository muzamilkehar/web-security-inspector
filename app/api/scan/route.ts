import { NextRequest } from 'next/server';
import { runSecurityAudit } from '@/lib/scanner';

// Enforce standard Node.js server runtime (required for 'net', 'tls', and 'dns')
export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60; // Allows up to 60s for full DNS, TLS handshakes, and port probes

export async function POST(req: NextRequest) {
  let url: string;
  try {
    const body = await req.json();
    url = body.url;
  } catch {
    return new Response(JSON.stringify({ error: 'Invalid JSON body.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  if (!url || typeof url !== 'string') {
    return new Response(JSON.stringify({ error: 'Valid URL is required.' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  const encoder = new TextEncoder();

  const stream = new ReadableStream({
    async start(controller) {
      const sendEvent = (event: string, data: any) => {
        controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
      };

      try {
        sendEvent('progress', { message: 'Initiating security audit worker...' });

        const result = await runSecurityAudit(url, (progressMsg) => {
          sendEvent('progress', { message: progressMsg });
        });

        sendEvent('complete', result);
        controller.close();
      } catch (err: any) {
        sendEvent('error', { message: err.message || 'Audit encountered an unexpected failure.' });
        controller.close();
      }
    },
  });

  return new Response(stream, {
    headers: {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no', // Disables proxy buffering on Nginx/Render reverse proxies so SSE streams smoothly
    },
  });
}