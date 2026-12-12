import { corsHeaders, jsonResponse } from '../_lib/messengerCore.js';
import { resolvePlatformIntegrations } from '../_lib/platformConfig.js';

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function onRequestGet(context) {
  const env = context.env || {};
  const info = resolvePlatformIntegrations(env);

  const cloudinarySignedReady = Boolean(
    (info.cloudinaryCloudName || info.viteCloudinaryCloudName) &&
      info.cloudinaryApiKey &&
      info.cloudinaryApiSecret
  );
  const whatsappReady = Boolean(info.whatsappCloudToken && info.whatsappPhoneNumberId);
  const messengerReady = Boolean(info.pageAccessToken);
  const pushReady = Boolean((info.vapidPublicKey && info.vapidPrivateKey) || info.fcmServerKey || info.vapidPublicKey);

  return jsonResponse({
    ok: true,
    cloudinarySignedReady,
    whatsappReady,
    messengerReady,
    pushReady,
    vapidPublicKey: info.vapidPublicKey || '',
    publicCloudName: info.viteCloudinaryCloudName || info.cloudinaryCloudName || '',
    publicUploadPreset: info.cloudinaryUploadPreset || '',
    firebasePushConfig: info.firebasePushConfig,
    firebaseSource: info.activeFb.source,
    envSources: info.envSources,
  });
}
