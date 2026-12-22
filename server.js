// NOTE: Heap limit must be set at startup, not at runtime.
// NODE_OPTIONS is read by Node before module code executes.
// Setting it here has no effect on the current process.
// Configure via platform env or launch script instead:
//   NODE_OPTIONS=--max-old-space-size=1024 node server.js
// Or via Vercel/project environment configuration.

import 'dotenv/config';
import './src/vipsEnv.js';
import express from 'express';
import helmet from 'helmet';
import pino from 'pino';
import pinoHttp from 'pino-http';
import crypto from 'node:crypto';
import { brotliCompress } from 'node:zlib';
import { promisify } from 'node:util';
import authenticate from './src/authenticate.js';
import params from './src/params.js';
import proxy from './src/proxy.js';
import { getMetrics, checkHealth } from './src/compress.js';
import memoryGovernor from './src/memoryGovernor.js';
import adaptiveDirector from './src/adaptiveDirector.js';
import inflight from './src/inflight.js';
import rateLimiter from './src/rateLimiter.js';

const brotliCompressAsync = promisify(brotliCompress);

const app = express();

function parseTrustProxy(value) {
  if (value === undefined) return 1;
  if (value === 'false') return false;
  if (value === 'true') return true;
  const n = parseInt(value, 10);
  return Number.isFinite(n) ? n : value;
}

app.disable('x-powered-by');
app.set('trust proxy', parseTrustProxy(process.env.TRUST_PROXY));

app.use(
  helmet({
    contentSecurityPolicy: false,
    frameguard: { action: 'deny' },
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    referrerPolicy: { policy: 'no-referrer' }
  })
);

// Request ID middleware
app.use((req, res, next) => {
  const rawReqId = req.headers['x-request-id'];
  const reqId =
    typeof rawReqId === 'string' && /^[A-Za-z0-9._:-]{1,64}$/.test(rawReqId) ? rawReqId : crypto.randomUUID();
  req.id = reqId;
  res.setHeader('X-Request-ID', reqId);
  inflight.enter();
  let inflightLeft = false;
  const inflightLeave = () => {
    if (!inflightLeft) {
      inflightLeft = true;
      inflight.leave();
    }
  };
  res.on('close', inflightLeave);
  res.on('finish', inflightLeave);
  const ac = new AbortController();
  try {
    Object.defineProperty(req, 'signal', {
      value: ac.signal,
      writable: true,
      configurable: true
    });
  } catch {
    req.abortSignal = ac.signal;
  }
  res.on('close', () => {
    if (!res.writableEnded) ac.abort(new Error('CLIENT_DISCONNECT'));
  });
  next();
});

// Response headers left out of the request log: constant security headers, and diagnostic headers whose
// values are already logged as event fields (COMPRESS, FORMAT_DECISION, ENCODE_SLOT, RESPONSE_FINAL).
const LOG_SKIPPED_RESPONSE_HEADERS = new Set([
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'origin-agent-cluster',
  'referrer-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-dns-prefetch-control',
  'x-download-options',
  'x-frame-options',
  'x-permitted-cross-domain-policies',
  'x-xss-protection',
  'content-security-policy',
  'vary',
  'last-modified',
  'x-request-id',
  'x-vercel-internal-timing',
  'x-adaptive-concurrency',
  'x-adaptive-limit',
  'x-adaptive-active',
  'x-adaptive-bucket',
  'x-adaptive-budget',
  'x-adaptive-predicted',
  'x-adaptive-effort',
  'x-adaptive-risk',
  'x-adaptive-pressure',
  'x-adaptive-encode-wait',
  'x-adaptive-encode-queued',
  'x-adaptive-encode-active',
  'x-adaptive-actual',
  'x-adaptive-error',
  'x-memory-governor',
  'x-pixel-cost',
  'x-cpu-lag',
  'x-cpu-pressure',
  'x-format-reason',
  'x-output-width',
  'x-output-height',
  'x-encode-dims',
  'x-encode-effort',
  'x-encode-quality',
  'x-processing-time',
  'x-compression-ratio',
  'x-bytes-saved',
  'x-quality-grade',
  'x-quality-score',
  'x-image-type',
  'x-watchdog-timings',
  'x-sharpen',
  'x-upstream-content-length',
  'x-palette'
]);

// One log entry per request: info-level event lines are held until that request's own
// "request completed" line, then written together as its `events` list.
// Warnings, errors and lines without a request ID are written immediately.
const HELD_MAX_REQUESTS = 500;
const HELD_MAX_EVENTS = 100;
const HELD_MAX_AGE_MS = 120000;
const CLOSED_MAX_REQUESTS = 2000;
const CLOSED_MAX_AGE_MS = 60000;
const heldEvents = new Map();
const closedRequests = new Map();
const stdoutStream = pino.destination(1);

function writeLogLine(entry) {
  stdoutStream.write(`${typeof entry === 'string' ? entry.trimEnd() : JSON.stringify(entry)}\n`);
}

function writeHeldAsLines(requestId, held) {
  for (const event of held.events) {
    writeLogLine({ level: 'info', reqId: requestId, ...event });
  }
}

// Name each event by its `event` field, so the viewer shows FETCH_COMPLETE instead of 0.
// A repeated name gets a hyphen and a count: COMPRESS, COMPRESS-2, COMPRESS-3.
function namedEvents(events) {
  const used = new Set();

  return Object.fromEntries(
    events.map(({ event, ...fields }) => {
      const name = String(event ?? fields.msg ?? 'EVENT');
      let key = name;

      for (let count = 2; used.has(key); count += 1) key = `${name}-${count}`;

      used.add(key);
      return [key, fields];
    })
  );
}

function holdEvent(requestId, event) {
  let held = heldEvents.get(requestId);

  if (!held) {
    if (heldEvents.size >= HELD_MAX_REQUESTS) {
      const [oldestId, oldest] = heldEvents.entries().next().value;
      heldEvents.delete(oldestId);
      writeHeldAsLines(oldestId, oldest);
    }

    held = { at: Date.now(), events: [], dropped: 0, completion: null, timer: null, finalSeen: false };
    heldEvents.set(requestId, held);
  }

  if (held.events.length < HELD_MAX_EVENTS) held.events.push(event);
  else held.dropped += 1;

  // RESPONSE_FINAL is the last line logged for a request, so the combined line can be written now.
  if (event.event === 'RESPONSE_FINAL') {
    held.finalSeen = true;
    if (held.completion) writeCombinedLine(requestId);
  }
}

function writeCombinedLine(requestId) {
  const held = heldEvents.get(requestId);

  if (!held || !held.completion) return;

  clearTimeout(held.timer);
  heldEvents.delete(requestId);

  if (closedRequests.size >= CLOSED_MAX_REQUESTS) {
    closedRequests.delete(closedRequests.keys().next().value);
  }

  closedRequests.set(requestId, Date.now());

  const entry = held.completion;

  entry.events = namedEvents(held.events);
  if (held.dropped) entry.eventsDropped = held.dropped;

  writeLogLine(entry);
}

function sweepHeldEvents(force = false) {
  const now = Date.now();

  for (const [requestId, held] of heldEvents) {
    if (force || now - held.at > HELD_MAX_AGE_MS) {
      if (held.completion) {
        writeCombinedLine(requestId);
        continue;
      }

      heldEvents.delete(requestId);
      writeHeldAsLines(requestId, held);
    }
  }

  for (const [requestId, closedAt] of closedRequests) {
    if (now - closedAt > CLOSED_MAX_AGE_MS) closedRequests.delete(requestId);
  }
}

setInterval(sweepHeldEvents, 30000).unref();

process.on('exit', () => {
  sweepHeldEvents(true);

  try {
    stdoutStream.flushSync();
  } catch {
    // Nothing more can be done while exiting.
  }
});

const logDestination = {
  write(line) {
    let entry;

    try {
      entry = JSON.parse(line);
    } catch {
      writeLogLine(line);
      return;
    }

    const requestId = typeof entry.reqId === 'string' ? entry.reqId : '';

    if (requestId && entry.event && entry.level === 'info' && !closedRequests.has(requestId)) {
      const { level, reqId, req, ...event } = entry;

      holdEvent(requestId, event);
      return;
    }

    // Warnings appear only in the request's combined entry. Errors are also written immediately below, so they
    // survive if the instance dies before the request finishes.
    if (requestId && (entry.level === 'warn' || entry.level === 'error') && !closedRequests.has(requestId)) {
      const { reqId, req, ...copy } = entry;

      holdEvent(requestId, copy);

      if (entry.level === 'warn') return;
    }

    if (requestId && (entry.msg === 'request completed' || entry.msg === 'request errored')) {
      let held = heldEvents.get(requestId);

      if (!held) {
        held = { at: Date.now(), events: [], dropped: 0, completion: null, timer: null, finalSeen: false };
        heldEvents.set(requestId, held);
      }

      held.completion = entry;

      // Normally RESPONSE_FINAL was already logged or follows in the same instant. If it never comes, write anyway.
      if (held.finalSeen) writeCombinedLine(requestId);
      else held.timer = setTimeout(() => writeCombinedLine(requestId), 100);
      return;
    }

    writeLogLine(line);
  }
};

const logger = pino(
  {
    level: process.env.LOG_LEVEL || 'info',
    formatters: {
      level: (label) => ({ level: label }),
      // Drop pid, hostname and the per-request `req` binding: every line carries its own `reqId`.
      bindings: () => ({})
    },
    timestamp: pino.stdTimeFunctions.isoTime
  },
  logDestination
);

// A stray promise rejection would otherwise terminate the instance and cut every other download running on it.
process.on('unhandledRejection', (reason) => {
  logger.error(
    { event: 'UNHANDLED_REJECTION', error: String(reason?.message || reason).split('?')[0] },
    '[UNHANDLED REJECTION]'
  );
});

// Instance start marker: lets you line up cold starts and recycles with slow or stuck periods.
logger.info(
  {
    event: 'INSTANCE_START',
    node: process.version,
    onVercel: Boolean(process.env.VERCEL),
    memoryCeilingMB: memoryGovernor.MEMORY_CEILING_MB,
    rssMB: memoryGovernor.getRssMB(),
    rateLimitStore: rateLimiter.DISTRIBUTED_ENABLED ? 'upstash' : 'memory'
  },
  '[INSTANCE START]'
);

app.use(
  pinoHttp({
    logger,
    // Instance snapshot on every access-log line (inflight = other requests running at completion).
    customSuccessObject: (req, res, val) => ({
      ...val,
      req: { id: req.id, method: req.method, url: req.url },
      reqId: req.id,
      rssMB: memoryGovernor.getRssMB(),
      inflight: inflight.current(),
      uptimeSec: Math.floor(process.uptime()),
      ...(res.writableFinished ? {} : { aborted: true })
    }),
    customErrorObject: (req, res, err, val) => ({
      ...val,
      req: { id: req.id, method: req.method, url: req.url },
      reqId: req.id,
      rssMB: memoryGovernor.getRssMB(),
      inflight: inflight.current(),
      uptimeSec: Math.floor(process.uptime()),
      ...(res.writableFinished ? {} : { aborted: true })
    }),
    serializers: {
      res(res) {
        const headers = {};

        for (const [name, value] of Object.entries(res.headers || {})) {
          if (!LOG_SKIPPED_RESPONSE_HEADERS.has(name)) headers[name] = value;
        }

        return { statusCode: res.statusCode, headers };
      },
      req(req) {
        let url = req.url || '';

        url = url.replace(
          /([?&])(api|apikey|api_key|token|access_token|sig|signature|session|auth|secret|key|password)=([^&]*)/gi,
          '$1$2=[REDACTED]'
        );

        if (process.env.LOG_FULL_URL !== 'true') {
          // An unencoded url= value runs to the end of the query: its own parameters (often signed) belong to it.
          url = url.replace(/([?&]url=)(https?:\/\/.*|[^&]*)/i, (_m, prefix, value) => {
            try {
              const target = /^https?:\/\//i.test(value) ? value : decodeURIComponent(value);
              return prefix + encodeURIComponent(new URL(target).origin + '/*');
            } catch {
              return prefix + '[REDACTED]';
            }
          });
        }

        return {
          id: req.id,
          method: req.method,
          url
        };
      }
    }
  })
);

app.use((req, res, next) => {
  res.on('finish', () => {
    const log = req.log || logger;

    const rawLength = res.getHeader('content-length');
    const contentLength = rawLength === undefined ? null : String(rawLength);
    const contentType = String(res.getHeader('content-type') || '');
    const ghost = String(res.getHeader('x-ghost') || '').toLowerCase() === 'true';
    const ghostReason = String(res.getHeader('x-ghost-reason') || '');
    const status = res.statusCode;

    const emptyBody = contentLength === null || contentLength === '0';
    const suspicious = status === 304 || status >= 400 || ghost || emptyBody || contentType.startsWith('image/');

    if (!suspicious) return;

    log.info(
      {
        event: 'RESPONSE_FINAL',
        reqId: req.id,
        status,
        contentLength,
        contentType: contentType || null,
        ghost,
        ghostReason,
        adaptiveConcurrency: String(res.getHeader('x-adaptive-concurrency') || ''),
        memoryGovernor: String(res.getHeader('x-memory-governor') || ''),
        encodeWait: String(res.getHeader('x-adaptive-encode-wait') || ''),
        encodeQueued: String(res.getHeader('x-adaptive-encode-queued') || ''),
        timeoutGuillotine: String(res.getHeader('x-timeout-guillotine') || ''),
        path: String(req.url || '').split('?')[0]
      },
      '[RESPONSE FINAL]'
    );
  });

  next();
});

// Brotli JSON compression for admin endpoints
app.use((req, res, next) => {
  const acceptEncoding = req.headers['accept-encoding'] || '';
  if (!acceptEncoding.includes('br')) return next();

  const originalJson = res.json.bind(res);

  res.json = async (body) => {
    try {
      const raw = JSON.stringify(body);

      if (raw.length < 1024) {
        return originalJson(body);
      }

      const compressed = await brotliCompressAsync(Buffer.from(raw));

      res.setHeader('Content-Encoding', 'br');
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Content-Length', compressed.length);
      res.setHeader('Vary', 'Accept-Encoding');

      return res.end(compressed);
    } catch {
      return originalJson(body);
    }
  };

  next();
});

// CORS / OPTIONS handler
app.use((req, res, next) => {
  if (req.method === 'OPTIONS') {
    res.setHeader('Allow', 'GET, HEAD, OPTIONS');
    const corsOrigin = process.env.CORS_ORIGIN || '*';
    res.setHeader('Access-Control-Allow-Origin', corsOrigin);
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'x-api-key, content-type, authorization');
    res.setHeader('Access-Control-Max-Age', '86400');
    return res.status(204).end();
  }
  next();
});

app.use((req, res, next) => {
  if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
    res.setHeader('Allow', 'GET, HEAD, OPTIONS');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }
  next();
});

// Health endpoints
app.get('/healthz', (req, res) => {
  res.json({ status: 'ok' });
});

app.get('/favicon.ico', (req, res) => {
  res.status(204).end();
});

// /metrics requires auth
app.get('/metrics', authenticate, (req, res) => {
  res.json(getMetrics());
});

// /deep-health requires auth
app.get('/deep-health', authenticate, async (req, res) => {
  try {
    const health = await checkHealth();
    res.status(health.healthy ? 200 : 503).json({
      ...health,
      adaptiveDirector: adaptiveDirector.getStatus()
    });
  } catch (err) {
    res.status(500).json({ error: 'Health check failed' });
  }
});

// Main pipeline
app.use(authenticate, params, proxy);

// 404
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// Global error handler
app.use((err, req, res, next) => {
  const reqId = req.id || 'unknown';
  const safeMessage = err?.message ? String(err.message).split('?')[0] : 'Unknown error';
  const log = req.log || logger;

  log.error({ reqId, error: safeMessage }, '[SERVER ERROR]');

  if (res.headersSent) {
    return req.socket?.destroy();
  }

  res.status(500).json({ error: 'Internal server error' });
});

if (!process.env.VERCEL) {
  const PORT = parseInt(process.env.PORT, 10) || 3000;
  app.listen(PORT, () => {
    logger.info(`[SERVER] Listening on port ${PORT}`);
    logger.info(`[SERVER] Memory ceiling: ${memoryGovernor.MEMORY_CEILING_MB}MB`);
  });
}

export default app;
