import { captureEmailView } from "./visual-client.js";
import { authHeaders, hasServerPermission, includeVisualCheck, isLocalServer, loadSettings } from "../settings.js";

// Which server and token to use come from Ollie's settings page (settings.js, options.html).
const GMAIL_ROOT = "https://gmail.googleapis.com/gmail/v1/users/me/messages";
const MAX_EMAIL_BYTES = 10 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 10_000;
// An upload (email, maybe a screenshot) can cross a slow link to a shared server.
const UPLOAD_TIMEOUT_MS = 60_000;
const SETTINGS_HINT = "Check the server address and token in Ollie's settings (right-click the Ollie icon, then Options).";
// The server's limits for the optional visual capture (app/main.py, app/visual/ocr.py).
const MAX_SNAPSHOT_BYTES = 1_000_000;
const MAX_SCREENSHOT_BYTES = 6 * 1024 * 1024;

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

async function callApi(settings, path, options = {}, timeout = REQUEST_TIMEOUT_MS) {
  let response;
  try {
    response = await fetch(`${settings.serverUrl}/v1${path}`, {
      ...options,
      headers: { ...authHeaders(settings), ...options.headers },
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(timeout),
    });
  } catch {
    throw new Error(isLocalServer(settings.serverUrl)
      ? "Could not reach the Ollie API. Start the backend on 127.0.0.1:8000 and try again."
      : `Could not reach the Ollie server at ${settings.serverUrl}. Check that Tailscale is connected and the server is running.`);
  }

  // Not every answer is JSON: Tailscale replies with plain text when the server behind it is down.
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) throw new Error(`${data.error?.message || "The server refused the access token."} ${SETTINGS_HINT}`);
  if (response.status === 502 && !isLocalServer(settings.serverUrl)) {
    throw new Error("Tailscale reached the shared computer, but the Ollie server isn't running there right now.");
  }
  if (!response.ok) throw new Error(data.error?.message || `Ollie API error (HTTP ${response.status}).`);
  return data;
}

async function captureForScan(tabId, file, messageId) {
  // The visual check is optional. If Gmail's view can't be captured (another tab is
  // active, several messages are expanded, no screenshot permission, the page moved),
  // the email is still analyzed on its own.
  if (tabId === undefined) return null;
  try {
    const capture = await captureEmailView({ tabId, bytes: await file.arrayBuffer(), sourceMessageId: messageId });
    const snapshot = JSON.stringify(capture.snapshot);
    if (new Blob([snapshot]).size > MAX_SNAPSHOT_BYTES) throw new Error("the page snapshot is too large");
    // A screenshot over the limit is left out; the page snapshot is still compared.
    const screenshot = capture.screenshot.size <= MAX_SCREENSHOT_BYTES ? capture.screenshot : null;
    return { snapshot, screenshot };
  } catch (error) {
    console.info(`Ollie: visual check skipped (${error.message}).`);
    return null;
  }
}

/** Scan one Gmail message: download it, capture how Gmail shows it (when allowed and
 * possible), send it to the Ollie server chosen in the settings, and wait for the report.
 * tabId is the Gmail tab, needed for the visual capture; without it the email is sent alone.
 * The visual capture is sent to this computer's server, and to a shared server only when
 * the settings page's screenshot switch is on.
 */
export async function scanMessage(messageId, tabId) {
  const settings = await loadSettings();
  if (!(await hasServerPermission(settings.serverUrl))) {
    throw new Error(`Ollie isn't allowed to reach ${settings.serverUrl} yet. Open Ollie's settings (right-click the Ollie icon, then Options) and click Save and test.`);
  }
  // Check the server before requesting permission to read a message.
  const health = await callApi(settings, "/health");
  if (health.status !== "ok") throw new Error("The Ollie API is unavailable.");

  const file = await getGmailMessage(messageId);
  const form = new FormData();
  form.append("file", file, "message.eml");
  const capture = includeVisualCheck(settings) ? await captureForScan(tabId, file, messageId) : null;
  if (capture) {
    form.append("snapshot", capture.snapshot);
    if (capture.screenshot) form.append("screenshot", capture.screenshot, "message.png");
  }
  const { id } = await callApi(settings, "/analyses", { method: "POST", body: form }, UPLOAD_TIMEOUT_MS);
  if (!id) throw new Error("The Ollie API did not return an analysis ID.");

  const deadline = Date.now() + 6 * 60_000;
  while (Date.now() < deadline) {
    const analysis = await callApi(settings, `/analyses/${encodeURIComponent(id)}`);
    if (analysis.status === "done" && analysis.report) return analysis.report;
    if (analysis.status === "failed") throw new Error(analysis.error?.message || "Ollie could not analyze this message.");
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
  throw new Error("The analysis took too long to complete.");
}
