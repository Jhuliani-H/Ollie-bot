/** Visual check integration (see docs/visual-checker.md).
 * sourceMessageId is Gmail's data-legacy-message-id, not the RFC Message-ID header.
 * These functions do not retrieve email, infer identity, or send anything to a model.
 */

/** Capture the selected message as Gmail displays it, bound to the exact raw email bytes.
 * Needs the Gmail tab to be active and the activeTab permission (granted when the user
 * clicks Ollie's toolbar button on that tab).
 * Returns { snapshot, screenshot }: the page snapshot object and a PNG Blob of the message body.
 * Throws an Error when the capture is not possible.
 */
export async function captureEmailView({ tabId, bytes, sourceMessageId }) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  const rawSha256 = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
  const capture = await chrome.runtime.sendMessage({ type: 'OLLIE_CAPTURE_VISUAL', tabId, rawSha256, sourceMessageId });
  if (!capture || capture.error) throw new Error(capture?.error || 'The visual capture did not answer.');
  return { snapshot: capture.snapshot, screenshot: await (await fetch(capture.screenshot)).blob() };
}

/** Standalone visual check: POST /v1/visual-checks with the capture, without a verdict.
 * The Scan button instead sends the capture with the email to POST /v1/analyses (scan.js).
 * token: the server's access token, when it was started with one. (A server in remote
 * mode has no /v1/visual-checks route.)
 */
export async function checkEmailView({ tabId, rawEmail, sourceMessageId, apiBase = 'http://127.0.0.1:8000', token = '' }) {
  const bytes = await rawEmail.arrayBuffer();
  const { snapshot, screenshot } = await captureEmailView({ tabId, bytes, sourceMessageId });
  const form = new FormData();
  form.append('file', new Blob([bytes], { type: 'message/rfc822' }), 'message.eml');
  form.append('snapshot', JSON.stringify(snapshot));
  form.append('screenshot', screenshot, 'message.png');
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  const response = await fetch(`${apiBase}/v1/visual-checks`, { method: 'POST', body: form, headers });
  if (!response.ok) throw new Error(`Visual check failed (${response.status}).`);
  return response.json();
}
