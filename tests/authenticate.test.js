import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

const AUTH_ENV_KEYS = [
  'LOGIN',
  'PASSWORD',
  'API_KEY',
  'VERCEL_SERVICE_KEY',
  'ALLOW_QUERY_API_KEY',
  'UPSTASH_REDIS_REST_URL',
  'UPSTASH_REDIS_REST_TOKEN',
  'LOG_LEVEL'
];

// authenticate.js reads its environment once at import time, so each case imports a fresh copy
// (the ?tag suffix gives it a separate module instance) with only the variables that case needs.
async function loadAuthenticate(tag, env) {
  const saved = {};
  for (const key of AUTH_ENV_KEYS) {
    saved[key] = process.env[key];
    delete process.env[key];
  }
  process.env.LOG_LEVEL = 'silent';
  Object.assign(process.env, env);

  try {
    const mod = await import(`../src/authenticate.js?${tag}`);
    return mod.default;
  } finally {
    for (const key of AUTH_ENV_KEYS) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  }
}

function makeReq({ headers = {}, query = {}, ip }) {
  return { headers, query, ip, log: { error() {}, warn() {}, info() {} } };
}

function makeRes() {
  return {
    statusCode: 200,
    body: null,
    headers: {},
    setHeader(name, value) {
      this.headers[name.toLowerCase()] = value;
    },
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    }
  };
}

describe('authenticate middleware', () => {
  test('refuses to serve when no credentials are configured', async () => {
    const authenticate = await loadAuthenticate('no-creds', {});
    const res = makeRes();
    let nextCalled = false;

    await authenticate(makeReq({ ip: '203.0.113.10' }), res, () => {
      nextCalled = true;
    });

    assert.equal(res.statusCode, 500);
    assert.equal(nextCalled, false);
  });

  test('accepts a correct x-api-key header', async () => {
    const authenticate = await loadAuthenticate('good-key', { API_KEY: 'correct-horse-battery' });
    const res = makeRes();
    let nextCalled = false;

    await authenticate(makeReq({ headers: { 'x-api-key': 'correct-horse-battery' }, ip: '203.0.113.11' }), res, () => {
      nextCalled = true;
    });

    assert.equal(nextCalled, true);
    assert.equal(res.statusCode, 200);
  });

  test('rejects a wrong x-api-key header with 401', async () => {
    const authenticate = await loadAuthenticate('bad-key', { API_KEY: 'correct-horse-battery' });
    const res = makeRes();
    let nextCalled = false;

    await authenticate(makeReq({ headers: { 'x-api-key': 'wrong-key' }, ip: '203.0.113.12' }), res, () => {
      nextCalled = true;
    });

    assert.equal(res.statusCode, 401);
    assert.equal(nextCalled, false);
  });

  test('ignores a query-string key unless ALLOW_QUERY_API_KEY is enabled', async () => {
    const authenticate = await loadAuthenticate('query-off', { API_KEY: 'correct-horse-battery' });
    const res = makeRes();
    let nextCalled = false;

    await authenticate(makeReq({ query: { api: 'correct-horse-battery' }, ip: '203.0.113.13' }), res, () => {
      nextCalled = true;
    });

    assert.equal(res.statusCode, 401);
    assert.equal(nextCalled, false);
  });
});
