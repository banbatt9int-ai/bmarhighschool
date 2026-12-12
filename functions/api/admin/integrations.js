import { corsHeaders, jsonResponse, verifyFirebaseCaller } from '../../_lib/messengerCore.js';
import { maskSecret, resolvePlatformIntegrations } from '../../_lib/platformConfig.js';

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function onRequestGet(context) {
  const env = context.env || {};
  const caller = await verifyFirebaseCaller(context.request, env);
  if (!caller || !['super_admin'].includes(caller.role)) {
    return jsonResponse({ error: 'Super Admin authorization required.' }, 403);
  }

  const info = resolvePlatformIntegrations(env);
  return jsonResponse({
    cloudinaryCloudName: info.cloudinaryCloudName || '',
    cloudinaryApiKey: info.cloudinaryApiKey || '',
    hasCloudinaryApiSecret: Boolean(info.cloudinaryApiSecret),
    cloudinaryApiSecretMasked: maskSecret(info.cloudinaryApiSecret),
    viteCloudinaryCloudName: info.viteCloudinaryCloudName || '',
    cloudinaryUploadPreset: info.cloudinaryUploadPreset || '',
    hasWhatsappCloudToken: Boolean(info.whatsappCloudToken),
    whatsappCloudTokenMasked: maskSecret(info.whatsappCloudToken),
    whatsappPhoneNumberId: info.whatsappPhoneNumberId || '',
    messengerPageId: info.pageId || '',
    hasMessengerPageAccessToken: Boolean(info.pageAccessToken),
    messengerPageAccessTokenMasked: maskSecret(info.pageAccessToken),
    hasMessengerAppSecret: Boolean(info.appSecret),
    messengerAppSecretMasked: maskSecret(info.appSecret),
    messengerVerifyToken: info.verifyToken || '',
    vapidPublicKey: info.vapidPublicKey || '',
    hasVapidPrivateKey: Boolean(info.vapidPrivateKey),
    vapidPrivateKeyMasked: maskSecret(info.vapidPrivateKey),
    hasFcmServerKey: Boolean(info.fcmServerKey),
    fcmServerKeyMasked: maskSecret(info.fcmServerKey),
    envSources: info.envSources,
    updatedAt: null,
    updatedBy: 'Cloudflare Variables & Secrets',
  });
}

export async function onRequestPost(context) {
  const env = context.env || {};
  const caller = await verifyFirebaseCaller(context.request, env);
  if (!caller || !['super_admin'].includes(caller.role)) {
    return jsonResponse({ error: 'Super Admin authorization required.' }, 403);
  }

  return jsonResponse(
    {
      ok: false,
      error:
        'On Cloudflare Pages, server secrets (PAGE_ACCESS_TOKEN, APP_SECRET, WHATSAPP_CLOUD_TOKEN, CLOUDINARY_API_SECRET) must be set in Cloudflare Dashboard → Settings → Variables and Secrets.',
    },
    400
  );
}
