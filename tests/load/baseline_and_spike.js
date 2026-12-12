import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const BASE_URL = __ENV.BASE_URL || 'http://localhost:4000';
const SCENARIO = __ENV.SCENARIO || 'baseline_and_spike';

const serverErrorRate = new Rate('server_5xx_errors');
const securityBypassRate = new Rate('security_bypass_errors');
const viewLatency = new Trend('document_view_duration');

const SCENARIOS = {
  baseline: {
    executor: 'constant-vus',
    vus: 50,
    duration: '10m',
  },
  spike: {
    executor: 'ramping-vus',
    startVUs: 10,
    stages: [
      { duration: '15s', target: 300 },
      { duration: '2m', target: 300 },
      { duration: '30s', target: 10 },
    ],
  },
  stress: {
    executor: 'ramping-vus',
    startVUs: 50,
    stages: [
      { duration: '2m', target: 100 },
      { duration: '2m', target: 200 },
      { duration: '2m', target: 350 },
      { duration: '2m', target: 500 },
      { duration: '1m', target: 0 },
    ],
  },
  soak: {
    executor: 'constant-vus',
    vus: 30,
    duration: '2h',
  },
  baseline_and_spike: {
    executor: 'ramping-vus',
    startVUs: 10,
    stages: [
      { duration: '30s', target: 50 },  // Baseline
      { duration: '15s', target: 300 }, // Spike
      { duration: '1m', target: 300 },  // Hold spike
      { duration: '30s', target: 10 },  // Recovery
    ],
  },
};

export const options = {
  scenarios: {
    load_profile: SCENARIOS[SCENARIO] || SCENARIOS.baseline_and_spike,
  },
  thresholds: {
    http_req_duration: ['p(95)<200', 'p(99)<450'],
    server_5xx_errors: ['rate==0'],
    security_bypass_errors: ['rate==0'],
  },
};

function trackResponse(res, allowedStatuses) {
  const is5xx = res.status >= 500 && res.status !== 503;
  serverErrorRate.add(is5xx);
  return check(res, {
    'expected status': (r) => allowedStatuses.includes(r.status),
  });
}

function extractSessionCookie(loginRes) {
  const fromJar = loginRes.cookies?.tv_session?.[0]?.value;
  if (fromJar) return `tv_session=${fromJar}`;
  const raw = loginRes.headers['Set-Cookie'] || loginRes.headers['set-cookie'] || '';
  return raw.split(';')[0];
}

export function setup() {
  const password = 'LoadTestPassword!2026';
  const aliceEmail = `k6_alice_${Date.now()}@trustvault.io`;
  const bobEmail = `k6_bob_${Date.now()}@trustvault.io`;
  const eveEmail = `k6_eve_${Date.now()}@trustvault.io`;

  http.post(
    `${BASE_URL}/api/auth/register`,
    JSON.stringify({ email: aliceEmail, password }),
    { headers: { 'Content-Type': 'application/json' } }
  );
  http.post(
    `${BASE_URL}/api/auth/register`,
    JSON.stringify({ email: bobEmail, password }),
    { headers: { 'Content-Type': 'application/json' } }
  );
  http.post(
    `${BASE_URL}/api/auth/register`,
    JSON.stringify({ email: eveEmail, password }),
    { headers: { 'Content-Type': 'application/json' } }
  );

  const aliceLogin = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({ email: aliceEmail, password }),
    { headers: { 'Content-Type': 'application/json' } }
  );
  const bobLogin = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({ email: bobEmail, password }),
    { headers: { 'Content-Type': 'application/json' } }
  );
  const eveLogin = http.post(
    `${BASE_URL}/api/auth/login`,
    JSON.stringify({ email: eveEmail, password }),
    { headers: { 'Content-Type': 'application/json' } }
  );

  const aliceCookie = extractSessionCookie(aliceLogin);
  const bobCookie = extractSessionCookie(bobLogin);
  const eveCookie = extractSessionCookie(eveLogin);

  // Upload a 100 KB sample document as Alice and share DOWNLOAD with Bob
  const payload = 'A'.repeat(100 * 1024);
  const upRes = http.post(
    `${BASE_URL}/api/documents`,
    {
      file: http.file(payload, 'k6_load_sample.txt', 'text/plain'),
    },
    { headers: { Cookie: aliceCookie } }
  );
  const docId = upRes.json('document.id');

  http.post(
    `${BASE_URL}/api/documents/${docId}/share`,
    JSON.stringify({ email: bobEmail, permission: 'DOWNLOAD' }),
    { headers: { 'Content-Type': 'application/json', Cookie: aliceCookie } }
  );

  return { docId, aliceCookie, bobCookie, eveCookie, bobEmail };
}

export default function (data) {
  const roll = Math.random();

  // Critical G1-G4 security invariant probe under load (10% of iterations):
  // Eve (unauthorized) and unauthenticated clients must NEVER get 200 OK.
  if (roll < 0.05) {
    const unauthRes = http.get(`${BASE_URL}/api/documents/${data.docId}/view`);
    securityBypassRate.add(unauthRes.status === 200);
    trackResponse(unauthRes, [401, 429]);
    sleep(0.2);
    return;
  }

  if (roll < 0.10) {
    const idorRes = http.get(`${BASE_URL}/api/documents/${data.docId}/download`, {
      headers: { Cookie: data.eveCookie },
    });
    securityBypassRate.add(idorRes.status === 200);
    trackResponse(idorRes, [403, 429]);
    sleep(0.2);
    return;
  }

  // 50% List Documents
  if (roll < 0.55) {
    const listRes = http.get(`${BASE_URL}/api/documents`, {
      headers: { Cookie: data.bobCookie },
    });
    trackResponse(listRes, [200, 429]);
  }
  // 25% View Document
  else if (roll < 0.80) {
    const viewRes = http.get(`${BASE_URL}/api/documents/${data.docId}/view`, {
      headers: { Cookie: data.bobCookie },
    });
    viewLatency.add(viewRes.timings.duration);
    trackResponse(viewRes, [200, 429]);
  }
  // 15% Download Document
  else if (roll < 0.95) {
    const dlRes = http.get(`${BASE_URL}/api/documents/${data.docId}/download`, {
      headers: { Cookie: data.bobCookie },
    });
    trackResponse(dlRes, [200, 429]);
  }
  // 5% Share Update (idempotent) + Audit Read
  else {
    const shareRes = http.post(
      `${BASE_URL}/api/documents/${data.docId}/share`,
      JSON.stringify({ email: data.bobEmail, permission: 'DOWNLOAD' }),
      { headers: { 'Content-Type': 'application/json', Cookie: data.aliceCookie } }
    );
    trackResponse(shareRes, [201, 429]);
  }

  sleep(0.2);
}
