/** Integration hook: call from the Scan click handler once the matching raw .eml is available.
 * sourceMessageId is Gmail's data-legacy-message-id, not the RFC Message-ID header.
 * This function does not retrieve email, infer identity, or send anything to a model.
 */
export async function checkEmailView({ tabId, rawEmail, sourceMessageId, apiBase = 'http://127.0.0.1:8000' }) {
  const bytes = await rawEmail.arrayBuffer();
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  const rawSha256 = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  const capture = await chrome.runtime.sendMessage({ type: 'OLLIE_CAPTURE_VISUAL', tabId, rawSha256, sourceMessageId });
  if (capture.error) throw new Error(capture.error);
  const form = new FormData();
  form.append('file', new Blob([bytes], { type: 'message/rfc822' }), 'message.eml');
  form.append('snapshot', JSON.stringify(capture.snapshot));
  form.append('screenshot', await (await fetch(capture.screenshot)).blob(), 'message.png');
  const response = await fetch(`${apiBase}/v1/visual-checks`, { method: 'POST', body: form });
  if (!response.ok) throw new Error(`Visual check failed (${response.status}).`);
  return response.json();
}
