// Pure Web-Standard ES Module for Cloudflare Pages Functions
// Zero Node.js built-ins (no node:crypto, no node:fs, no express).
// Supports Meta Facebook Messenger Graph API v21.0 + Firestore REST API + Firebase Auth verification.

export const DEFAULT_FIREBASE_PROJECT_ID = 'grand-carver-1smzh';
export const DEFAULT_FIREBASE_DATABASE_ID = 'ai-studio-85f11457-72aa-4812-b41d-4a90c9a937d9';
export const DEFAULT_FIREBASE_API_KEY = 'AIzaSyDbBdU5n-9SG29Io6Fxrqq5AZhAGx8v3c4';
export const BOOTSTRAP_ADMIN_EMAIL = 'banbatt9int@gmail.com';
export const META_GRAPH_VERSION = 'v21.0';
export const ALLOWED_META_TAGS = new Set([
  'CONFIRMED_EVENT_UPDATE',
  'ACCOUNT_UPDATE',
  'POST_PURCHASE_UPDATE',
]);
export const STAFF_ADMIN_ROLES = new Set([
  'super_admin',
  'school_admin',
  'head_teacher',
  'teacher',
  'accountant',
  'receptionist',
]);

export function corsHeaders(origin = '*') {
  return {
    'Access-Control-Allow-Origin': origin || '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Hub-Signature-256',
    'Cache-Control': 'no-store',
  };
}

export function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...corsHeaders(),
      ...extraHeaders,
    },
  });
}

export function textResponse(text, status = 200, extraHeaders = {}) {
  return new Response(String(text ?? ''), {
    status,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      ...corsHeaders(),
      ...extraHeaders,
    },
  });
}

export function readEnv(env, ...keys) {
  for (const k of keys) {
    const val = env && typeof env[k] === 'string' ? env[k].trim() : '';
    if (val) return val;
  }
  return '';
}

export function resolveMessengerEnv(env = {}) {
  const pageId = readEnv(env, 'PAGE_ID', 'MESSENGER_PAGE_ID', 'FB_PAGE_ID');
  const pageAccessToken = readEnv(
    env,
    'PAGE_ACCESS_TOKEN',
    'MESSENGER_PAGE_ACCESS_TOKEN',
    'FB_PAGE_ACCESS_TOKEN'
  );
  const appSecret = readEnv(env, 'APP_SECRET', 'MESSENGER_APP_SECRET', 'FB_APP_SECRET');
  const verifyToken = readEnv(env, 'VERIFY_TOKEN', 'MESSENGER_VERIFY_TOKEN', 'FB_VERIFY_TOKEN');
  const projectId =
    readEnv(env, 'FIREBASE_PROJECT_ID', 'VITE_FIREBASE_PROJECT_ID') || DEFAULT_FIREBASE_PROJECT_ID;
  const databaseId =
    readEnv(env, 'FIREBASE_FIRESTORE_DATABASE_ID', 'VITE_FIREBASE_FIRESTORE_DATABASE_ID') ||
    DEFAULT_FIREBASE_DATABASE_ID;
  const apiKey =
    readEnv(env, 'FIREBASE_API_KEY', 'VITE_FIREBASE_API_KEY') || DEFAULT_FIREBASE_API_KEY;

  return {
    pageId,
    pageAccessToken,
    appSecret,
    verifyToken,
    projectId,
    databaseId,
    apiKey,
  };
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i += 1) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

export async function verifyMetaSignature(rawBodyText, signatureHeader, appSecret) {
  if (!appSecret) {
    // Allow if APP_SECRET is not set yet, but report warning in diagnostics
    return { valid: true, skipped: true };
  }
  if (!signatureHeader || !signatureHeader.startsWith('sha256=')) {
    return { valid: false, skipped: false, reason: 'Missing sha256 signature header' };
  }
  try {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
      'raw',
      enc.encode(appSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const sigBuf = await crypto.subtle.sign('HMAC', key, enc.encode(rawBodyText));
    const expectedHex =
      'sha256=' +
      Array.from(new Uint8Array(sigBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    const ok = timingSafeEqualStr(expectedHex, signatureHeader.trim().toLowerCase());
    return { valid: ok, skipped: false, reason: ok ? undefined : 'Signature mismatch' };
  } catch (err) {
    return {
      valid: false,
      skipped: false,
      reason: err instanceof Error ? err.message : 'Signature verification failed',
    };
  }
}

export function isValidPsid(val) {
  if (typeof val !== 'string') return false;
  const cleaned = val.trim();
  // Meta PSIDs are strictly numeric strings (typically 14-20 digits); never phone numbers with + or spaces
  return /^\d{6,40}$/.test(cleaned) && !cleaned.startsWith('01');
}

export function sanitizeDocId(raw, fallbackPrefix = 'doc') {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .slice(0, 120);
  return cleaned || `${fallbackPrefix}_${Date.now()}`;
}

// ---------------------------------------------------------------------------
// Google Service Account JWT & Firestore REST Client (Web Crypto RS256)
// ---------------------------------------------------------------------------

function base64UrlEncode(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pemToArrayBuffer(pem) {
  const clean = pem
    .replace(/\\n/g, '\n')
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

export function parseServiceAccountEnv(env = {}) {
  const rawJson = readEnv(env, 'FIREBASE_SERVICE_ACCOUNT_JSON', 'GOOGLE_SERVICE_ACCOUNT_JSON');
  if (rawJson) {
    try {
      const parsed = JSON.parse(rawJson);
      if (parsed.client_email && parsed.private_key) {
        return {
          projectId: String(parsed.project_id || '').trim(),
          clientEmail: String(parsed.client_email).trim(),
          privateKey: String(parsed.private_key).replace(/\\n/g, '\n'),
        };
      }
    } catch {
      // Ignore invalid JSON
    }
  }
  const clientEmail = readEnv(env, 'FIREBASE_CLIENT_EMAIL', 'GOOGLE_CLIENT_EMAIL');
  const privateKey = readEnv(env, 'FIREBASE_PRIVATE_KEY', 'GOOGLE_PRIVATE_KEY');
  if (clientEmail && privateKey) {
    return {
      projectId: readEnv(env, 'FIREBASE_PROJECT_ID', 'VITE_FIREBASE_PROJECT_ID'),
      clientEmail,
      privateKey: privateKey.replace(/\\n/g, '\n'),
    };
  }
  return null;
}

let cachedSaToken = { token: '', expMs: 0, email: '' };

export async function getGoogleServiceAccessToken(env = {}) {
  const sa = parseServiceAccountEnv(env);
  if (!sa) return null;
  const nowSec = Math.floor(Date.now() / 1000);
  if (
    cachedSaToken.token &&
    cachedSaToken.email === sa.clientEmail &&
    cachedSaToken.expMs > Date.now() + 60_000
  ) {
    return { accessToken: cachedSaToken.token, projectId: sa.projectId };
  }

  try {
    const header = base64UrlEncode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const payload = base64UrlEncode(
      JSON.stringify({
        iss: sa.clientEmail,
        scope: 'https://www.googleapis.com/auth/datastore',
        aud: 'https://oauth2.googleapis.com/token',
        iat: nowSec,
        exp: nowSec + 3600,
      })
    );
    const signingInput = `${header}.${payload}`;
    const key = await crypto.subtle.importKey(
      'pkcs8',
      pemToArrayBuffer(sa.privateKey),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const sig = await crypto.subtle.sign(
      'RSASSA-PKCS1-v1_5',
      key,
      new TextEncoder().encode(signingInput)
    );
    const jwt = `${signingInput}.${base64UrlEncode(sig)}`;

    const resp = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion: jwt,
      }),
    });
    if (!resp.ok) return null;
    const json = await resp.json();
    if (!json.access_token) return null;
    cachedSaToken = {
      token: json.access_token,
      expMs: Date.now() + (Number(json.expires_in || 3500) - 60) * 1000,
      email: sa.clientEmail,
    };
    return { accessToken: json.access_token, projectId: sa.projectId };
  } catch {
    return null;
  }
}

export function toFirestoreValue(val) {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === 'string') return { stringValue: val };
  if (typeof val === 'boolean') return { booleanValue: val };
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) return { integerValue: '0' };
    return Number.isInteger(val) ? { integerValue: String(val) } : { doubleValue: val };
  }
  if (val instanceof Date) return { timestampValue: val.toISOString() };
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map((v) => toFirestoreValue(v)) } };
  }
  if (typeof val === 'object') {
    const fields = {};
    for (const [k, v] of Object.entries(val)) {
      if (v !== undefined) fields[k] = toFirestoreValue(v);
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

export function fromFirestoreValue(val) {
  if (!val || typeof val !== 'object') return undefined;
  if ('nullValue' in val) return null;
  if ('stringValue' in val) return val.stringValue;
  if ('booleanValue' in val) return val.booleanValue;
  if ('integerValue' in val) return Number(val.integerValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('timestampValue' in val) return val.timestampValue;
  if ('arrayValue' in val) {
    return (val.arrayValue?.values || []).map((v) => fromFirestoreValue(v));
  }
  if ('mapValue' in val) {
    const out = {};
    const fields = val.mapValue?.fields || {};
    for (const [k, v] of Object.entries(fields)) {
      out[k] = fromFirestoreValue(v);
    }
    return out;
  }
  return undefined;
}

export function fromFirestoreDoc(doc) {
  if (!doc || !doc.name) return null;
  const parts = String(doc.name).split('/');
  const id = parts[parts.length - 1];
  const out = { id };
  const fields = doc.fields || {};
  for (const [k, v] of Object.entries(fields)) {
    out[k] = fromFirestoreValue(v);
  }
  return out;
}

function getFirestoreBaseUrl(cfg, saProjectId) {
  const pid = cfg.projectId || saProjectId || DEFAULT_FIREBASE_PROJECT_ID;
  const dbId = cfg.databaseId || DEFAULT_FIREBASE_DATABASE_ID || '(default)';
  return `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    pid
  )}/databases/${encodeURIComponent(dbId)}/documents`;
}

export async function resolveFirestoreAuth(env, callerIdToken = '') {
  const cfg = resolveMessengerEnv(env);
  const saAuth = await getGoogleServiceAccessToken(env);
  if (saAuth?.accessToken) {
    return {
      mode: 'service_account',
      bearerToken: saAuth.accessToken,
      baseUrl: getFirestoreBaseUrl(cfg, saAuth.projectId),
    };
  }
  if (callerIdToken) {
    return {
      mode: 'user_token',
      bearerToken: callerIdToken,
      baseUrl: getFirestoreBaseUrl(cfg, ''),
    };
  }
  return null;
}

export async function fsGetDoc(fsAuth, collectionPath, docId) {
  if (!fsAuth) return null;
  const url = `${fsAuth.baseUrl}/${collectionPath}/${encodeURIComponent(docId)}`;
  const resp = await fetch(url, {
    headers: { Authorization: `Bearer ${fsAuth.bearerToken}` },
  });
  if (resp.status === 404) return null;
  if (!resp.ok) {
    const txt = await resp.text().catch(() => '');
    throw new Error(`Firestore GET ${collectionPath}/${docId} (${resp.status}): ${txt.slice(0, 180)}`);
  }
  const doc = await resp.json();
  return fromFirestoreDoc(doc);
}

export async function fsSetDoc(fsAuth, collectionPath, docId, dataObj) {
  if (!fsAuth) return null;
  const url = `${fsAuth.baseUrl}/${collectionPath}/${encodeURIComponent(docId)}`;
  const fields = {};
  for (const [k, v] of Object.entries(dataObj)) {
    if (v !== undefined) fields[k] = toFirestoreValue(v);
  }
  const resp = await fetch(url, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${fsAuth.bearerToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fields }),
  });
  if (!resp.ok) {
    const txt = await resp.text().catch(() => '');
    throw new Error(`Firestore SET ${collectionPath}/${docId} (${resp.status}): ${txt.slice(0, 200)}`);
  }
  return fromFirestoreDoc(await resp.json());
}

export async function fsPatchDoc(fsAuth, collectionPath, docId, patchObj) {
  if (!fsAuth) return null;
  const keys = Object.keys(patchObj).filter((k) => patchObj[k] !== undefined);
  if (keys.length === 0) return null;
  const params = new URLSearchParams();
  keys.forEach((k) => params.append('updateMask.fieldPaths', k));
  const url = `${fsAuth.baseUrl}/${collectionPath}/${encodeURIComponent(docId)}?${params.toString()}`;
  const fields = {};
  keys.forEach((k) => {
    fields[k] = toFirestoreValue(patchObj[k]);
  });
  const resp = await fetch(url, {
    method: 'PATCH',
    headers: {
      Authorization: `Bearer ${fsAuth.bearerToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fields }),
  });
  if (!resp.ok) {
    const txt = await resp.text().catch(() => '');
    throw new Error(`Firestore PATCH ${collectionPath}/${docId} (${resp.status}): ${txt.slice(0, 200)}`);
  }
  return fromFirestoreDoc(await resp.json());
}

export async function fsListCollection(fsAuth, collectionPath, pageSize = 100) {
  if (!fsAuth) return [];
  const url = `${fsAuth.baseUrl}/${collectionPath}?pageSize=${Math.min(Math.max(1, pageSize), 300)}`;
  const resp = await fetch(url, {
    headers: { Authorization: `Bearer ${fsAuth.bearerToken}` },
  });
  if (!resp.ok) return [];
  const json = await resp.json();
  return Array.isArray(json.documents) ? json.documents.map((d) => fromFirestoreDoc(d)).filter(Boolean) : [];
}

// ---------------------------------------------------------------------------
// Firebase ID Token + Staff/Admin Role Verification
// ---------------------------------------------------------------------------

export async function verifyFirebaseCaller(request, env = {}) {
  const authHeader = request.headers.get('Authorization') || '';
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match || !match[1]) return null;
  const idToken = match[1].trim();
  const cfg = resolveMessengerEnv(env);

  try {
    const lookupResp = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(cfg.apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ idToken }),
      }
    );
    if (!lookupResp.ok) return null;
    const lookupJson = await lookupResp.json();
    const user = Array.isArray(lookupJson.users) ? lookupJson.users[0] : null;
    if (!user || !user.localId) return null;

    const uid = String(user.localId);
    const email = String(user.email || '').trim();
    const emailVerified = Boolean(user.emailVerified);
    const displayName = String(user.displayName || email || uid).trim();

    const fsAuth = await resolveFirestoreAuth(env, idToken);
    let role = '';
    if (email.toLowerCase() === BOOTSTRAP_ADMIN_EMAIL && emailVerified) {
      role = 'super_admin';
    } else if (fsAuth) {
      const adminDoc = await fsGetDoc(fsAuth, 'admins', uid).catch(() => null);
      if (adminDoc) {
        role = String(adminDoc.role || 'school_admin');
      } else {
        const userDoc = await fsGetDoc(fsAuth, 'users', uid).catch(() => null);
        if (userDoc && userDoc.active !== false) {
          role = String(userDoc.role || '');
        }
      }
    }

    return {
      uid,
      email,
      emailVerified,
      displayName,
      role,
      idToken,
      isStaffOrAdmin: STAFF_ADMIN_ROLES.has(role),
      isAdmin: ['super_admin', 'school_admin', 'head_teacher'].includes(role),
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Meta Graph API Integration & 24h Standard Messaging Window Policy
// ---------------------------------------------------------------------------

export async function fetchFacebookPageProfile(env = {}) {
  const cfg = resolveMessengerEnv(env);
  if (!cfg.pageAccessToken) {
    return {
      connected: false,
      pageId: cfg.pageId || '',
      pageName: '',
      error: 'PAGE_ACCESS_TOKEN not configured on server',
    };
  }
  const target = cfg.pageId ? encodeURIComponent(cfg.pageId) : 'me';
  try {
    const resp = await fetch(
      `https://graph.facebook.com/${META_GRAPH_VERSION}/${target}?fields=id,name,username&access_token=${encodeURIComponent(
        cfg.pageAccessToken
      )}`
    );
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error) {
      const errMsg = data?.error?.message || `Graph API HTTP ${resp.status}`;
      return {
        connected: false,
        pageId: cfg.pageId || '',
        pageName: '',
        error: errMsg,
        errorCode: data?.error?.code,
      };
    }
    return {
      connected: true,
      pageId: String(data.id || cfg.pageId || ''),
      pageName: String(data.name || ''),
      pageUsername: String(data.username || ''),
    };
  } catch (err) {
    return {
      connected: false,
      pageId: cfg.pageId || '',
      pageName: '',
      error: err instanceof Error ? err.message : 'Network error reaching Meta Graph API',
    };
  }
}

export function evaluateMessagingPolicy({ guardianDoc, settingsDoc, explicitTag }) {
  if (guardianDoc) {
    if (guardianDoc.status === 'disconnected' || guardianDoc.status === 'blocked') {
      return {
        allowed: false,
        reason: `Guardian Messenger status is "${guardianDoc.status}"`,
      };
    }
    if (guardianDoc.consent === false) {
      return {
        allowed: false,
        reason: 'Guardian opt-in consent is turned off',
      };
    }
  }

  const lastAt = guardianDoc?.lastInteractionAt ? Date.parse(String(guardianDoc.lastInteractionAt)) : NaN;
  const within24h = Number.isFinite(lastAt) && Date.now() - lastAt <= 24 * 60 * 60 * 1000;

  if (within24h) {
    return {
      allowed: true,
      messagingType: 'RESPONSE',
      tag: undefined,
      within24h: true,
    };
  }

  const allowTagFallback = settingsDoc?.allowMessageTagFallback === true;
  const candidateTag = String(explicitTag || settingsDoc?.defaultMessageTag || '').trim();
  if (allowTagFallback && ALLOWED_META_TAGS.has(candidateTag)) {
    return {
      allowed: true,
      messagingType: 'MESSAGE_TAG',
      tag: candidateTag,
      within24h: false,
    };
  }

  const enforceWindow = settingsDoc?.enforce24hWindow !== false;
  if (!enforceWindow) {
    return {
      allowed: true,
      messagingType: 'RESPONSE',
      tag: undefined,
      within24h: false,
    };
  }

  return {
    allowed: false,
    within24h: false,
    reason: Number.isFinite(lastAt)
      ? '24-hour Meta messaging window expired (>24h since last guardian interaction)'
      : 'No recent guardian interaction timestamp within 24 hours',
  };
}

export async function recordMessengerLog(fsAuth, entry) {
  if (!fsAuth) return;
  const nowIso = new Date().toISOString();
  const docId = sanitizeDocId(
    `mlog_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    'mlog'
  );
  await fsSetDoc(fsAuth, 'messenger_logs', docId, {
    studentId: String(entry.studentId || '').slice(0, 120),
    studentCode: String(entry.studentCode || '').slice(0, 40),
    studentName: String(entry.studentName || '').slice(0, 160),
    guardianName: String(entry.guardianName || '').slice(0, 160),
    psid: String(entry.psid || '').slice(0, 80),
    moduleType: String(entry.moduleType || 'Direct Message').slice(0, 60),
    subject: String(entry.subject || '').slice(0, 160),
    messageText: String(entry.messageText || '').slice(0, 1500),
    direction: entry.direction === 'inbound' ? 'inbound' : 'outbound',
    status: String(entry.status || 'Pending').slice(0, 30),
    messagingType: String(entry.messagingType || '').slice(0, 40),
    tag: String(entry.tag || '').slice(0, 60),
    fbMessageId: String(entry.fbMessageId || '').slice(0, 140),
    errorCode: entry.errorCode !== undefined && entry.errorCode !== null ? String(entry.errorCode) : '',
    errorMessage: String(entry.errorMessage || '').slice(0, 500),
    sentByName: String(entry.sentByName || '').slice(0, 160),
    sentByRole: String(entry.sentByRole || '').slice(0, 60),
    createdAt: nowIso,
  }).catch(() => {});
}

export async function sendMessengerGraphMessage({
  env,
  fsAuth,
  psid,
  text,
  moduleType = 'Direct Message',
  subject = '',
  studentId = '',
  studentCode = '',
  studentName = '',
  guardianName = '',
  sentByName = '',
  sentByRole = '',
  explicitTag = '',
  bypassPolicy = false,
}) {
  const cfg = resolveMessengerEnv(env);
  const cleanPsid = String(psid || '').trim();
  const cleanText = String(text || '').trim().slice(0, 1900);

  if (!isValidPsid(cleanPsid)) {
    const errReason = 'Invalid PSID (must be a numeric Facebook Page-Scoped ID, not a phone number)';
    await recordMessengerLog(fsAuth, {
      studentId,
      studentCode,
      studentName,
      guardianName,
      psid: cleanPsid,
      moduleType,
      subject,
      messageText: cleanText,
      status: 'Failed',
      errorMessage: errReason,
      sentByName,
      sentByRole,
    });
    return { ok: false, status: 'Failed', errorMessage: errReason };
  }

  if (!cleanText) {
    return { ok: false, status: 'Failed', errorMessage: 'Message text is empty' };
  }

  if (!cfg.pageAccessToken) {
    const errReason = 'PAGE_ACCESS_TOKEN is not configured';
    await recordMessengerLog(fsAuth, {
      studentId,
      studentCode,
      studentName,
      guardianName,
      psid: cleanPsid,
      moduleType,
      subject,
      messageText: cleanText,
      status: 'Pending',
      errorMessage: errReason,
      sentByName,
      sentByRole,
    });
    return { ok: false, status: 'Pending', errorMessage: errReason };
  }

  const settingsDoc = fsAuth
    ? await fsGetDoc(fsAuth, 'messenger_settings', 'main').catch(() => null)
    : null;
  const guardianDoc = fsAuth
    ? await fsGetDoc(fsAuth, 'guardian_messenger', cleanPsid).catch(() => null)
    : null;

  if (!bypassPolicy) {
    const policy = evaluateMessagingPolicy({ guardianDoc, settingsDoc, explicitTag });
    if (!policy.allowed) {
      await recordMessengerLog(fsAuth, {
        studentId,
        studentCode,
        studentName,
        guardianName: guardianName || guardianDoc?.guardianName || '',
        psid: cleanPsid,
        moduleType,
        subject,
        messageText: cleanText,
        status: 'Skipped',
        errorMessage: policy.reason || 'Blocked by Messenger 24-hour policy',
        sentByName,
        sentByRole,
      });
      return {
        ok: false,
        status: 'Skipped',
        errorMessage: policy.reason || 'Blocked by Messenger 24-hour policy',
      };
    }
    var messagingType = policy.messagingType;
    var tag = policy.tag;
  } else {
    var messagingType = 'RESPONSE';
    var tag = undefined;
  }

  const endpointTarget = cfg.pageId ? encodeURIComponent(cfg.pageId) : 'me';
  const payload = {
    recipient: { id: cleanPsid },
    messaging_type: messagingType,
    ...(tag ? { tag } : {}),
    message: { text: cleanText },
  };

  try {
    const resp = await fetch(
      `https://graph.facebook.com/${META_GRAPH_VERSION}/${endpointTarget}/messages?access_token=${encodeURIComponent(
        cfg.pageAccessToken
      )}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }
    );
    const data = await resp.json().catch(() => ({}));
    const nowIso = new Date().toISOString();

    if (!resp.ok || data.error) {
      const code = data?.error?.code ? String(data.error.code) : String(resp.status);
      const errMsg = data?.error?.message || `Meta Graph API HTTP ${resp.status}`;
      await recordMessengerLog(fsAuth, {
        studentId,
        studentCode,
        studentName,
        guardianName: guardianName || guardianDoc?.guardianName || '',
        psid: cleanPsid,
        moduleType,
        subject,
        messageText: cleanText,
        status: 'Failed',
        messagingType,
        tag: tag || '',
        errorCode: code,
        errorMessage: errMsg,
        sentByName,
        sentByRole,
      });
      if (fsAuth) {
        await fsSetDoc(fsAuth, 'messenger_settings', 'main', {
          ...(settingsDoc || {}),
          lastError: `${code ? `[${code}] ` : ''}${errMsg}`.slice(0, 400),
          lastErrorAt: nowIso,
          updatedAt: nowIso,
        }).catch(() => {});
      }
      return { ok: false, status: 'Failed', errorCode: code, errorMessage: errMsg };
    }

    const fbMessageId = String(data.message_id || '');
    await recordMessengerLog(fsAuth, {
      studentId,
      studentCode,
      studentName,
      guardianName: guardianName || guardianDoc?.guardianName || '',
      psid: cleanPsid,
      moduleType,
      subject,
      messageText: cleanText,
      status: 'Sent',
      messagingType,
      tag: tag || '',
      fbMessageId,
      sentByName,
      sentByRole,
    });
    if (fsAuth) {
      await fsSetDoc(fsAuth, 'messenger_settings', 'main', {
        ...(settingsDoc || {}),
        lastSuccessfulSendAt: nowIso,
        lastError: '',
        updatedAt: nowIso,
      }).catch(() => {});
    }
    return { ok: true, status: 'Sent', fbMessageId, messagingType, tag: tag || '' };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : 'Network error sending Messenger message';
    await recordMessengerLog(fsAuth, {
      studentId,
      studentCode,
      studentName,
      guardianName: guardianName || guardianDoc?.guardianName || '',
      psid: cleanPsid,
      moduleType,
      subject,
      messageText: cleanText,
      status: 'Failed',
      messagingType,
      tag: tag || '',
      errorMessage: errMsg,
      sentByName,
      sentByRole,
    });
    return { ok: false, status: 'Failed', errorMessage: errMsg };
  }
}

// ---------------------------------------------------------------------------
// Incoming Webhook Event Processor (Idempotent + Multi-Student PSID Support)
// ---------------------------------------------------------------------------

function extractStudentCandidates(text) {
  const cleaned = String(text || '').trim();
  if (!cleaned) return [];
  const tokens = cleaned
    .replace(/[\[\]"'():,;!?<>]/g, ' ')
    .split(/\s+/)
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean);
  return Array.from(new Set([cleaned.toLowerCase(), tokens[0] || '', ...tokens].filter(Boolean)));
}

export async function processMetaWebhookPayload(payload, env = {}) {
  if (!payload || payload.object !== 'page' || !Array.isArray(payload.entry)) {
    return { processed: 0, skipped: 0 };
  }

  const fsAuth = await resolveFirestoreAuth(env, '');
  const nowIso = new Date().toISOString();
  let studentsCache = null;
  let teachersCache = null;

  const ensureRosterLoaded = async () => {
    if (!fsAuth) return;
    if (studentsCache === null) {
      studentsCache = await fsListCollection(fsAuth, 'students', 300).catch(() => []);
    }
    if (teachersCache === null) {
      teachersCache = await fsListCollection(fsAuth, 'teachers', 200).catch(() => []);
    }
  };

  let processed = 0;
  let skipped = 0;

  for (const entry of payload.entry) {
    const messaging = Array.isArray(entry.messaging) ? entry.messaging : [];
    for (const ev of messaging) {
      const psid = String(ev?.sender?.id || '').trim();
      if (!isValidPsid(psid)) {
        skipped += 1;
        continue;
      }

      // Skip echo messages sent by our own Page
      if (ev?.message?.is_echo) {
        skipped += 1;
        continue;
      }

      const rawMid =
        ev?.message?.mid ||
        ev?.postback?.mid ||
        `${psid}_${ev?.timestamp || Date.now()}_${ev?.referral?.ref || 'ev'}`;
      const dedupId = sanitizeDocId(`wh_${rawMid}`, 'wh');

      if (fsAuth) {
        const existingEvt = await fsGetDoc(fsAuth, 'messenger_queue', dedupId).catch(() => null);
        if (existingEvt) {
          skipped += 1;
          continue;
        }
        await fsSetDoc(fsAuth, 'messenger_queue', dedupId, {
          psid,
          eventType: ev?.postback ? 'postback' : ev?.referral ? 'referral' : 'message',
          rawMid: String(rawMid).slice(0, 140),
          status: 'processed',
          receivedAt: nowIso,
        }).catch(() => {});
      }

      const rawRefOrText = String(
        ev?.referral?.ref ||
          ev?.postback?.referral?.ref ||
          ev?.postback?.payload ||
          ev?.message?.text ||
          ''
      ).trim();

      const existingGuardian = fsAuth
        ? await fsGetDoc(fsAuth, 'guardian_messenger', psid).catch(() => null)
        : null;

      let matchedStudent = null;
      let matchedTeacher = null;

      if (rawRefOrText && fsAuth) {
        await ensureRosterLoaded();
        const candidates = extractStudentCandidates(rawRefOrText);
        for (const s of studentsCache || []) {
          const fields = [s.studentCode, s.id, s.admissionNo, s.portalUserId, s.parentPortalUserId]
            .map((v) => String(v || '').trim().toLowerCase())
            .filter(Boolean);
          if (
            candidates.some((c) => fields.includes(c)) ||
            fields.some((f) => f.length >= 3 && rawRefOrText.toLowerCase().startsWith(`${f} `))
          ) {
            matchedStudent = s;
            break;
          }
        }
        if (!matchedStudent) {
          for (const t of teachersCache || []) {
            const fields = [t.teacherCode, t.id, t.portalUserId]
              .map((v) => String(v || '').trim().toLowerCase())
              .filter(Boolean);
            if (
              candidates.some((c) => fields.includes(c)) ||
              fields.some((f) => f.length >= 3 && rawRefOrText.toLowerCase().startsWith(`${f} `))
            ) {
              matchedTeacher = t;
              break;
            }
          }
        }
      }

      const nextStudentIds = Array.from(
        new Set([
          ...(Array.isArray(existingGuardian?.studentIds) ? existingGuardian.studentIds : []),
          ...(matchedStudent?.id ? [String(matchedStudent.id)] : []),
        ])
      );
      const nextStudentNames = Array.from(
        new Set([
          ...(Array.isArray(existingGuardian?.studentNames) ? existingGuardian.studentNames : []),
          ...(matchedStudent
            ? [String(matchedStudent.nameBn || matchedStudent.nameEn || matchedStudent.studentCode)]
            : []),
        ])
      );

      if (fsAuth) {
        await fsSetDoc(fsAuth, 'guardian_messenger', psid, {
          psid,
          guardianName:
            String(
              matchedStudent?.guardianNameBn ||
                matchedStudent?.fatherNameBn ||
                existingGuardian?.guardianName ||
                matchedTeacher?.nameBn ||
                'Guardian'
            ).slice(0, 160),
          studentIds: nextStudentIds,
          studentNames: nextStudentNames,
          teacherId: matchedTeacher?.id ? String(matchedTeacher.id) : existingGuardian?.teacherId || '',
          consent: true,
          status: 'active',
          lastInteractionAt: nowIso,
          lastMessagePreview: rawRefOrText.slice(0, 200),
          linkedSource: matchedStudent || matchedTeacher ? 'webhook_auto' : existingGuardian?.linkedSource || 'webhook_inbound',
          updatedAt: nowIso,
          createdAt: existingGuardian?.createdAt || nowIso,
        }).catch(() => {});

        if (matchedStudent?.id) {
          await fsPatchDoc(fsAuth, 'students', String(matchedStudent.id), {
            guardianMessengerId: psid,
            updatedAt: nowIso,
          }).catch(() => {});
        } else if (matchedTeacher?.id) {
          await fsPatchDoc(fsAuth, 'teachers', String(matchedTeacher.id), {
            messengerId: psid,
            updatedAt: nowIso,
          }).catch(() => {});
        }

        await recordMessengerLog(fsAuth, {
          studentId: matchedStudent?.id ? String(matchedStudent.id) : '',
          studentCode: matchedStudent?.studentCode ? String(matchedStudent.studentCode) : '',
          studentName: matchedStudent
            ? String(matchedStudent.nameBn || matchedStudent.nameEn || '')
            : matchedTeacher
              ? String(matchedTeacher.nameBn || matchedTeacher.nameEn || '')
              : '',
          guardianName: String(
            matchedStudent?.guardianNameBn || existingGuardian?.guardianName || ''
          ),
          psid,
          moduleType: matchedStudent || matchedTeacher ? 'Auto Connect' : 'Inbound Message',
          subject: matchedStudent ? 'Messenger Linked' : 'Guardian Interaction',
          messageText: rawRefOrText || '[Webhook Event]',
          direction: 'inbound',
          status: 'Sent',
        });

        await fsPatchDoc(fsAuth, 'messenger_settings', 'main', {
          lastWebhookEventAt: nowIso,
          webhookVerified: true,
          updatedAt: nowIso,
        }).catch(() => {});
      }

      if (matchedStudent) {
        const sName = String(matchedStudent.nameBn || matchedStudent.nameEn || matchedStudent.studentCode);
        await sendMessengerGraphMessage({
          env,
          fsAuth,
          psid,
          text: `ধন্যবাদ! ${sName} (${matchedStudent.studentCode || matchedStudent.id})-এর সাথে আপনার Facebook Messenger সফলভাবে সংযুক্ত হয়েছে। এখন থেকে স্কুলের সকল গুরুত্বপূর্ণ বার্তা এখানে পাবেন।`,
          moduleType: 'Auto Connect',
          subject: 'Confirmation Reply',
          studentId: String(matchedStudent.id),
          studentCode: String(matchedStudent.studentCode || ''),
          studentName: sName,
          bypassPolicy: true,
        });
      } else if (matchedTeacher) {
        const tName = String(matchedTeacher.nameBn || matchedTeacher.nameEn || matchedTeacher.teacherCode);
        await sendMessengerGraphMessage({
          env,
          fsAuth,
          psid,
          text: `ধন্যবাদ! ${tName}-এর প্রোফাইলের সাথে Facebook Messenger সংযুক্ত হয়েছে।`,
          moduleType: 'Auto Connect',
          subject: 'Teacher Confirmation',
          studentId: String(matchedTeacher.id),
          studentName: tName,
          bypassPolicy: true,
        });
      } else if (ev?.message?.text) {
        await sendMessengerGraphMessage({
          env,
          fsAuth,
          psid,
          text: 'স্কুল নোটিফিকেশন চালু করতে আপনার সন্তানের আইডি ও নাম লিখুন (যেমন: ST-101 Rahim) অথবা পোর্টালে থাকা "Facebook Messenger এ মেসেজ পেতে Connect করুন" বাটনে ক্লিক করুন।',
          moduleType: 'Auto Connect',
          subject: 'Onboarding Help',
          bypassPolicy: true,
        });
      }

      processed += 1;
    }
  }

  return { processed, skipped };
}
