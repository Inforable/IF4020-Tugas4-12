import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { ApiError, badRequest, notFound } from './errors.js';

export const MAX_BODY_BYTES = 64 * 1024 * 1024; // contract minimum is 32 MiB

export interface Req {
  query: URLSearchParams;
  json(): Promise<unknown>;
}
export type Handler = (req: Req) => Promise<{ status: number; body: unknown }> | { status: number; body: unknown };
export type Router = (method: 'GET' | 'POST', path: string, handler: Handler) => void;

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

const sendEmpty = (res: ServerResponse) => res.writeHead(204, CORS).end();

function send(res: ServerResponse, status: number, body: unknown) {
  const data = JSON.stringify(body);
  res.writeHead(status, { ...CORS, 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(data) });
  res.end(data);
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
    throw badRequest('VALIDATION_ERROR', 'Content-Type must be application/json.');
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) throw new ApiError(413, 'PAYLOAD_TOO_LARGE', 'Request body too large.');
    chunks.push(chunk as Buffer);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw badRequest('VALIDATION_ERROR', 'Request body is not valid JSON.');
  }
}

export function createHttpServer(register: (route: Router) => void): Server {
  const routes = new Map<string, Handler>();
  register((method, path, handler) => routes.set(`${method} ${path}`, handler));

  return createServer(async (req, res) => {
    try {
      let url: URL;
      try {
        url = new URL(req.url ?? '/', 'http://localhost');
      } catch {
        throw badRequest('VALIDATION_ERROR', 'Invalid request URL.');
      }
      if (req.method === 'OPTIONS') return sendEmpty(res);
      const handler = routes.get(`${req.method} ${url.pathname}`);
      if (!handler) throw notFound('NOT_FOUND', 'Route not found.');
      const out = await handler({ query: url.searchParams, json: () => readJson(req) });
      send(res, out.status, out.body);
    } catch (e) {
      if (e instanceof ApiError) return send(res, e.status, { error: { code: e.code, message: e.message } });
      console.error('Unhandled error:', e instanceof Error ? e.message : 'unknown');
      send(res, 500, { error: { code: 'INTERNAL_ERROR', message: 'Internal server error.' } });
    }
  });
}
