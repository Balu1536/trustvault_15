import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate } from 'k6/metrics';

const BASE_URL = __ENV.BASE_URL || 'http://localhost:4000';
const FILE_SIZE = 25 * 1024 * 1024; // 25 MB

const serverErrorRate = new Rate('server_5xx_errors');

export const options = {
  scenarios: {
    large_file_streaming: {
      executor: 'constant-vus',
      vus: 40,
      duration: '30s',
    },
  },
  thresholds: {
    server_5xx_errors: ['rate==0'],
    checks: ['rate==1'],
  },
};

function extractSessionCookie(loginRes) {
  const fromJar = loginRes.cookies?.tv_session?.[0]?.value;
  if (fromJar) return `tv_session=${fromJar}`;
  const raw = loginRes.headers['Set-Cookie'] || loginRes.headers['set-cookie'] || '';
  return raw.split(';')[0];
}

export function setup() {
  const password = 'StreamTestPassword!2026';
  const ts = Date.now();
  const aliceEmail = `k6_stream_alice_${ts}@trustvault.io`;
  const bobEmail = `k6_stream_bob_${ts}@trustvault.io`;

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

  const aliceCookie = extractSessionCookie(aliceLogin);
  const bobCookie = extractSessionCookie(bobLogin);

  // Upload 25 MB payload once as Alice and share DOWNLOAD with Bob
  const payload = new Uint8Array(FILE_SIZE);
  payload.fill(65); // 'A'
  const upRes = http.post(
    `${BASE_URL}/api/documents`,
    {
      file: http.file(payload.buffer, 'large_25mb.bin', 'application/octet-stream'),
    },
    { headers: { Cookie: aliceCookie }, timeout: '60s' }
  );
  const docId = upRes.json('document.id');

  http.post(
    `${BASE_URL}/api/documents/${docId}/share`,
    JSON.stringify({ email: bobEmail, permission: 'DOWNLOAD' }),
    { headers: { 'Content-Type': 'application/json', Cookie: aliceCookie } }
  );

  return { docId, bobCookie };
}

export default function (data) {
  const res = http.get(`${BASE_URL}/api/documents/${data.docId}/download`, {
    headers: { Cookie: data.bobCookie },
    responseType: 'none', // Stream without buffering 25MB * 40 in k6 client RAM
    timeout: '60s',
  });

  serverErrorRate.add(res.status >= 500);
  check(res, {
    'status is 200': (r) => r.status === 200,
    'content-disposition is attachment': (r) =>
      /attachment/i.test(r.headers['Content-Disposition'] || r.headers['content-disposition'] || ''),
  });

  sleep(0.2);
}
