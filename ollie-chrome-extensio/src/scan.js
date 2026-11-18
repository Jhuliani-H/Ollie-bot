const API_ROOT = "http://127.0.0.1:8000/v1";
const GMAIL_ROOT = "https://gmail.googleapis.com/gmail/v1/users/me/messages";
const MAX_EMAIL_BYTES = 10 * 1024 * 1024;

async function getGmailMessage(messageId) {
  let token;
  try {
    ({ token } = await chrome.identity.getAuthToken({ interactive: true }));
  } catch {
    throw new Error("Gmail authorization failed. Check the signed-in account and extension OAuth settings.");
  }
  if (!token) throw new Error("Gmail authorization did not grant access.");

  const response = await fetch(`${GMAIL_ROOT}/${encodeURIComponent(messageId)}?format=raw`, {
    headers: { Authorization: `Bearer ${token}` },
    redirect: "error",
    signal: AbortSignal.timeout(30_000),
  });
  if (response.status === 401) {
    await chrome.identity.removeCachedAuthToken({ token });
    throw new Error("Gmail authorization expired. Click Scan This Email to reconnect.");
  }
  if (response.status === 404) {
    throw new Error("Gmail could not find this message. Make sure Chrome authorized the account that owns it.");
  }
  if (response.status === 403) {
    const payload = await response.json().catch(() => null);
    const detail = payload?.error;
    const reason = detail?.details?.find?.(entry => entry?.reason)?.reason ?? detail?.errors?.[0]?.reason;
    const message = typeof detail?.message === "string" ? detail.message : "";
    const explanation = [reason, message].filter(Boolean).join(": ");
    throw new Error(explanation ? `Gmail denied access (HTTP 403). ${explanation}` : "Gmail denied access (HTTP 403).");
  }
  if (!response.ok) throw new Error(`Gmail could not read this message (HTTP ${response.status}).`);

  const { raw } = await response.json();
  if (typeof raw !== "string" || !raw) throw new Error("Gmail returned an empty message.");
  if (raw.length > Math.ceil(MAX_EMAIL_BYTES / 3) * 4) throw new Error("This email exceeds the 10 MB scan limit.");
  const decoded = atob(raw.replace(/-/g, "+").replace(/_/g, "/"));
  if (decoded.length > MAX_EMAIL_BYTES) throw new Error("This email exceeds the 10 MB scan limit.");
  const bytes = Uint8Array.from(decoded, character => character.charCodeAt(0));
  return new Blob([bytes], { type: "message/rfc822" });
}

async function callApi(path, options) {
  let response;
  try {
    response = await fetch(`${API_ROOT}${path}`, {
      ...options,
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new Error("Could not reach the Ollie API. Start the backend on 127.0.0.1:8000 and try again.");
  }

  const data = await response.json();
  if (!response.ok) throw new Error(data.error?.message || `Ollie API error (HTTP ${response.status}).`);
  return data;
}

export async function scanMessage(messageId) {
  // Check the local service before requesting permission to read a message.
  const health = await callApi("/health");
  if (health.status !== "ok") throw new Error("The Ollie API is unavailable.");

  const file = await getGmailMessage(messageId);
  const form = new FormData();
  form.append("file", file, "message.eml");
  const { id } = await callApi("/analyses", { method: "POST", body: form });
  if (!id) throw new Error("The Ollie API did not return an analysis ID.");

  const deadline = Date.now() + 6 * 60_000;
  while (Date.now() < deadline) {
    const analysis = await callApi(`/analyses/${encodeURIComponent(id)}`);
    if (analysis.status === "done" && analysis.report) return analysis.report;
    if (analysis.status === "failed") throw new Error(analysis.error?.message || "Ollie could not analyze this message.");
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  throw new Error("The analysis took too long to complete.");
}
