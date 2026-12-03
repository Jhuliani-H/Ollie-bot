/** Ollie's connection settings: which server receives scans, and its access token.
 *
 * Saved with chrome.storage.local: on this computer only, never synced to other
 * devices, and never written into the code (dist/ is committed to GitHub).
 * Used by the settings page (options.js) and by the side panel's scan (src/scan.js).
 * Both are extension pages, so their requests to the server are not subject to CORS.
 */

/** The server on this computer. The manifest always allows it. */
export const LOCAL_SERVER = "http://127.0.0.1:8000";

/** A fresh install: this computer's server, no token, no screenshots to shared servers. */
export const DEFAULT_SETTINGS = Object.freeze({ serverUrl: LOCAL_SERVER, token: "", sendScreenshotsRemote: false });

/** Turn a typed server address into one Ollie may use.
 *
 * Allowed: this computer (http://127.0.0.1:8000, also written as localhost:8000) and
 * https addresses ending in .ts.net (Tailscale). Other addresses could not be granted
 * by the manifest, or would send the token and emails unencrypted.
 * Returns { url } with only the scheme, host and port, or { error } with a sentence
 * for the person.
 */
export function normalizeServerUrl(text) {
  let value = String(text ?? "").trim();
  if (!value) return { error: "Enter the server address." };
  if (!value.includes("://")) {
    const lower = value.toLowerCase();
    const local = lower.startsWith("127.0.0.1") || lower.startsWith("localhost");
    value = (local ? "http://" : "https://") + value;
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    return { error: "That doesn't look like a web address." };
  }
  if (url.username || url.password) return { error: "The address must not contain a user name or password." };
  const host = url.hostname.toLowerCase();
  if (host === "127.0.0.1" || host === "localhost") {
    if (url.protocol !== "http:" || url.port !== "8000") {
      return { error: "The server on this computer is at http://127.0.0.1:8000." };
    }
    return { url: LOCAL_SERVER };
  }
  if (url.protocol !== "https:") {
    return { error: "A shared server must use https://, so the token and emails are encrypted." };
  }
  if (!host.endsWith(".ts.net")) {
    return { error: "A shared server must be a Tailscale address ending in .ts.net." };
  }
  return { url: url.origin };
}

/** Whether a token can be sent in a request header: visible ASCII characters, no spaces. */
export function isValidToken(token) {
  return [...token].every(character => character >= "!" && character <= "~");
}

export function isLocalServer(url) {
  return url === LOCAL_SERVER;
}

/** The permission pattern for exactly one server, e.g. "https://ollie-server.tail1a2b.ts.net/*". */
export function originPattern(url) {
  return `${url}/*`;
}

/** The saved settings, with anything missing or invalid replaced by the defaults. */
export async function loadSettings() {
  const stored = await chrome.storage.local.get({ ...DEFAULT_SETTINGS });
  const address = normalizeServerUrl(stored.serverUrl);
  const token = typeof stored.token === "string" ? stored.token.trim() : "";
  return {
    serverUrl: address.url ?? LOCAL_SERVER,
    token: isValidToken(token) ? token : "",
    sendScreenshotsRemote: stored.sendScreenshotsRemote === true,
  };
}

export async function saveSettings({ serverUrl, token, sendScreenshotsRemote }) {
  await chrome.storage.local.set({ serverUrl, token, sendScreenshotsRemote: Boolean(sendScreenshotsRemote) });
}

/** The Authorization header for the saved token, or no header without one. */
export function authHeaders(settings) {
  return settings.token ? { Authorization: `Bearer ${settings.token}` } : {};
}

/** Scans of this computer's server always include the visual check; shared servers only when switched on. */
export function includeVisualCheck(settings) {
  return isLocalServer(settings.serverUrl) || settings.sendScreenshotsRemote === true;
}

/** Whether Chrome lets the extension reach this server (granted on the settings page). */
export async function hasServerPermission(url) {
  if (isLocalServer(url)) return true; // listed in the manifest's host_permissions
  return chrome.permissions.contains({ origins: [originPattern(url)] });
}
