import { corsHeaders, jsonResponse } from '../_lib/messengerCore.js';
import { resolveActiveFirebaseConfig } from '../_lib/platformConfig.js';

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function onRequestGet(context) {
  const active = resolveActiveFirebaseConfig(context.env || {});
  return jsonResponse({
    config: active.config,
    isCustom: active.isCustom,
    source: active.source,
  });
}
