/* Ollie's settings page: server address, access token, and the screenshot switch.
 *
 * Saving asks Chrome for permission to reach exactly the saved address (nothing
 * broader), stores the settings in chrome.storage.local, then checks that the
 * server answers and accepts the token. Runs as an extension page, not in Gmail.
 */
import {
  LOCAL_SERVER, hasServerPermission, isLocalServer, isValidToken, loadSettings,
  normalizeServerUrl, originPattern, saveSettings,
} from "./settings.js";

const form = document.getElementById("settings-form");
const address = document.getElementById("server-url");
const token = document.getElementById("token");
const toggle = document.getElementById("toggle-token");
const screenshots = document.getElementById("send-screenshots");
const status = document.getElementById("status");
// A well-formed id that never exists. Asking for it shows whether the token is
// accepted (404 = accepted, 401 = refused) without uploading anything.
const PROBE_ID = "00000000-0000-4000-8000-000000000000";

function show(message, kind = "") {
  status.textContent = message;
  status.className = kind;
}

async function testConnection(url, tokenValue) {
  const headers = tokenValue ? { Authorization: `Bearer ${tokenValue}` } : {};
  const options = { credentials: "omit", redirect: "error", signal: AbortSignal.timeout(10_000) };
  try {
    const health = await fetch(`${url}/v1/health`, options);
    if (!health.ok) {
      return health.status === 502
        ? { ok: false, message: "Saved. Tailscale reached the shared computer, but the Ollie server isn't running there right now." }
        : { ok: false, message: `Saved, but the server answered with an error (HTTP ${health.status}).` };
    }
    const probe = await fetch(`${url}/v1/analyses/${PROBE_ID}`, { ...options, headers });
    if (probe.status === 401) {
      return { ok: false, message: "Saved, but the server refused the token. Check that it was copied completely." };
    }
    if (probe.status === 404) {
      return { ok: true, message: tokenValue ? "Saved. The server is reachable and accepted the token."
                                             : "Saved. The server is reachable and doesn't need a token." };
    }
    return { ok: false, message: `Saved, but the server answered unexpectedly (HTTP ${probe.status}).` };
  } catch {
    return {
      ok: false,
      message: isLocalServer(url)
        ? "Saved, but the server on this computer isn't answering. Start it, then click Save and test again."
        : "Saved, but the server isn't answering. Check that Tailscale is connected and the server is running.",
    };
  }
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  const checked = normalizeServerUrl(address.value);
  if (checked.error) {
    show(checked.error, "error");
    address.focus();
    return;
  }
  const tokenValue = token.value.trim();
  if (!isValidToken(tokenValue)) {
    show("The token can only contain letters, digits and simple symbols, with no spaces.", "error");
    token.focus();
    return;
  }
  const url = checked.url;
  if (!isLocalServer(url)) {
    // Asked first, while the click still counts: Chrome only shows the prompt for a user action.
    let granted = false;
    try {
      granted = await chrome.permissions.request({ origins: [originPattern(url)] });
    } catch {
      granted = false;
    }
    if (!granted) {
      show("Ollie needs your permission to reach that address. Nothing was saved.", "error");
      return;
    }
  }
  const previous = await loadSettings();
  await saveSettings({ serverUrl: url, token: tokenValue, sendScreenshotsRemote: screenshots.checked });
  address.value = url;
  // Keep only the permission in use: forget the previously saved shared server.
  if (!isLocalServer(previous.serverUrl) && previous.serverUrl !== url) {
    try {
      await chrome.permissions.remove({ origins: [originPattern(previous.serverUrl)] });
    } catch {
      // Already removed, for example in chrome://extensions.
    }
  }
  show("Saved. Testing the connection…");
  const result = await testConnection(url, tokenValue);
  show(result.message, result.ok ? "ok" : "error");
});

document.getElementById("use-local").addEventListener("click", () => {
  address.value = LOCAL_SERVER;
  show("Click Save and test to use the server on this computer.");
});

toggle.addEventListener("click", () => {
  const hidden = token.type === "password";
  token.type = hidden ? "text" : "password";
  toggle.textContent = hidden ? "Hide" : "Show";
});

(async () => {
  const settings = await loadSettings();
  address.value = settings.serverUrl;
  token.value = settings.token;
  screenshots.checked = settings.sendScreenshotsRemote;
  if (!(await hasServerPermission(settings.serverUrl))) {
    show("Click Save and test to allow Ollie to reach this address.", "error");
  }
})();
