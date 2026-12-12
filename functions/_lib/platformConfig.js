import {
  DEFAULT_FIREBASE_API_KEY,
  DEFAULT_FIREBASE_DATABASE_ID,
  DEFAULT_FIREBASE_PROJECT_ID,
  readEnv,
  resolveMessengerEnv,
} from './messengerCore.js';

export const ALLOWED_CLOUDINARY_FOLDERS = new Set([
  'school/banners',
  'school/notices',
  'school/students',
  'school/teachers',
  'school/settings',
  'school/library',
  'school/library/covers',
  'school/library/pdfs',
]);

export function maskSecret(val) {
  if (!val || typeof val !== 'string') return '';
  if (val.length <= 6) return '••••••';
  return `${val.slice(0, 3)}••••••${val.slice(-3)}`;
}

export function resolveActiveFirebaseConfig(env = {}) {
  const defaultCfg = {
    projectId: DEFAULT_FIREBASE_PROJECT_ID,
    appId: '1:205587376788:web:d45ec2f6e14a98dcd72281',
    apiKey: DEFAULT_FIREBASE_API_KEY,
    authDomain: `${DEFAULT_FIREBASE_PROJECT_ID}.firebaseapp.com`,
    firestoreDatabaseId: DEFAULT_FIREBASE_DATABASE_ID,
    storageBucket: `${DEFAULT_FIREBASE_PROJECT_ID}.firebasestorage.app`,
    messagingSenderId: '205587376788',
    measurementId: '',
  };

  const rawJson = readEnv(env, 'FIREBASE_CONFIG', 'FIREBASE_CONFIG_JSON', 'VITE_FIREBASE_CONFIG');
  if (rawJson) {
    try {
      const p = JSON.parse(rawJson);
      const projectId = String(p.projectId || '').trim();
      const apiKey = String(p.apiKey || '').trim();
      const appId = String(p.appId || '').trim();
      const authDomain = String(p.authDomain || (projectId ? `${projectId}.firebaseapp.com` : '')).trim();
      if (projectId && apiKey && appId && authDomain) {
        return {
          config: {
            projectId,
            apiKey,
            appId,
            authDomain,
            firestoreDatabaseId:
              readEnv(env, 'FIREBASE_FIRESTORE_DATABASE_ID', 'VITE_FIREBASE_FIRESTORE_DATABASE_ID') ||
              String(p.firestoreDatabaseId || '(default)').trim() ||
              '(default)',
            storageBucket:
              readEnv(env, 'FIREBASE_STORAGE_BUCKET', 'VITE_FIREBASE_STORAGE_BUCKET') ||
              String(p.storageBucket || '').trim(),
            messagingSenderId:
              readEnv(env, 'FIREBASE_MESSAGING_SENDER_ID', 'VITE_FIREBASE_MESSAGING_SENDER_ID') ||
              String(p.messagingSenderId || '').trim(),
            measurementId:
              readEnv(env, 'FIREBASE_MEASUREMENT_ID', 'VITE_FIREBASE_MEASUREMENT_ID') ||
              String(p.measurementId || '').trim(),
          },
          isCustom: true,
          source: 'env',
        };
      }
    } catch {
      // Ignore malformed JSON
    }
  }

  const projectId = readEnv(env, 'FIREBASE_PROJECT_ID', 'VITE_FIREBASE_PROJECT_ID');
  const apiKey = readEnv(env, 'FIREBASE_API_KEY', 'VITE_FIREBASE_API_KEY');
  const appId = readEnv(env, 'FIREBASE_APP_ID', 'VITE_FIREBASE_APP_ID');
  const authDomain =
    readEnv(env, 'FIREBASE_AUTH_DOMAIN', 'VITE_FIREBASE_AUTH_DOMAIN') ||
    (projectId ? `${projectId}.firebaseapp.com` : '');

  if (projectId && apiKey && appId && authDomain) {
    return {
      config: {
        projectId,
        apiKey,
        appId,
        authDomain,
        firestoreDatabaseId:
          readEnv(env, 'FIREBASE_FIRESTORE_DATABASE_ID', 'VITE_FIREBASE_FIRESTORE_DATABASE_ID') ||
          '(default)',
        storageBucket: readEnv(env, 'FIREBASE_STORAGE_BUCKET', 'VITE_FIREBASE_STORAGE_BUCKET'),
        messagingSenderId: readEnv(env, 'FIREBASE_MESSAGING_SENDER_ID', 'VITE_FIREBASE_MESSAGING_SENDER_ID'),
        measurementId: readEnv(env, 'FIREBASE_MEASUREMENT_ID', 'VITE_FIREBASE_MEASUREMENT_ID'),
      },
      isCustom: true,
      source: 'env',
    };
  }

  return {
    config: defaultCfg,
    isCustom: false,
    source: 'default',
  };
}

export function resolvePlatformIntegrations(env = {}) {
  const msg = resolveMessengerEnv(env);
  const cloudinaryCloudName = readEnv(env, 'CLOUDINARY_CLOUD_NAME', 'VITE_CLOUDINARY_CLOUD_NAME');
  const viteCloudinaryCloudName = readEnv(env, 'VITE_CLOUDINARY_CLOUD_NAME', 'CLOUDINARY_CLOUD_NAME');
  const cloudinaryApiKey = readEnv(env, 'CLOUDINARY_API_KEY');
  const cloudinaryApiSecret = readEnv(env, 'CLOUDINARY_API_SECRET');
  const cloudinaryUploadPreset = readEnv(env, 'CLOUDINARY_UPLOAD_PRESET', 'VITE_CLOUDINARY_UPLOAD_PRESET');
  const whatsappCloudToken = readEnv(env, 'WHATSAPP_CLOUD_TOKEN');
  const whatsappPhoneNumberId = readEnv(env, 'WHATSAPP_PHONE_NUMBER_ID');
  const vapidPublicKey = readEnv(
    env,
    'VAPID_PUBLIC_KEY',
    'VITE_VAPID_PUBLIC_KEY',
    'FIREBASE_VAPID_KEY',
    'VITE_FIREBASE_VAPID_KEY',
    'FIREBASE_PUSH_VAPID_KEY',
    'VITE_FIREBASE_PUSH_VAPID_KEY'
  );
  const vapidPrivateKey = readEnv(env, 'VAPID_PRIVATE_KEY');
  const fcmServerKey = readEnv(env, 'FCM_SERVER_KEY');

  const activeFb = resolveActiveFirebaseConfig(env);
  const firebasePushConfig = {
    apiKey: readEnv(env, 'FIREBASE_PUSH_API_KEY', 'VITE_FIREBASE_PUSH_API_KEY') || activeFb.config.apiKey,
    projectId: readEnv(env, 'FIREBASE_PUSH_PROJECT_ID', 'VITE_FIREBASE_PUSH_PROJECT_ID') || activeFb.config.projectId,
    messagingSenderId:
      readEnv(env, 'FIREBASE_PUSH_MESSAGING_SENDER_ID', 'VITE_FIREBASE_PUSH_MESSAGING_SENDER_ID') ||
      activeFb.config.messagingSenderId,
    appId: readEnv(env, 'FIREBASE_PUSH_APP_ID', 'VITE_FIREBASE_PUSH_APP_ID') || activeFb.config.appId,
    vapidKey: vapidPublicKey,
  };

  return {
    ...msg,
    activeFb,
    cloudinaryCloudName,
    viteCloudinaryCloudName,
    cloudinaryApiKey,
    cloudinaryApiSecret,
    cloudinaryUploadPreset,
    whatsappCloudToken,
    whatsappPhoneNumberId,
    vapidPublicKey,
    vapidPrivateKey,
    fcmServerKey,
    firebasePushConfig,
    envSources: {
      firebase: activeFb.source === 'env',
      cloudinary: Boolean(cloudinaryCloudName || cloudinaryApiKey || cloudinaryApiSecret || cloudinaryUploadPreset),
      push: Boolean(vapidPublicKey || vapidPrivateKey || fcmServerKey),
      whatsapp: Boolean(whatsappCloudToken || whatsappPhoneNumberId),
      messenger: Boolean(msg.pageAccessToken || msg.pageId || msg.verifyToken || msg.appSecret),
    },
  };
}

export async function sha1Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const hashBuf = await crypto.subtle.digest('SHA-1', bytes);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function normalizeWhatsappDigits(raw) {
  if (typeof raw !== 'string') return '';
  let digits = raw.replace(/\D/g, '');
  if (!digits) return '';
  if (digits.startsWith('01') && digits.length === 11) {
    digits = `88${digits}`;
  } else if (digits.startsWith('8801') && digits.length === 13) {
    // valid BD number
  }
  return digits.length >= 10 && digits.length <= 15 ? digits : '';
}
