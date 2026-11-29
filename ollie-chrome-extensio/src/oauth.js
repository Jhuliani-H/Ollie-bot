
export async function getGoogleAccessToken() {
  if (!globalThis.chrome?.identity?.getAuthToken) {
    throw new Error("Chrome identity API is unavailable.");
  }

  const { token } = await chrome.identity.getAuthToken({
    interactive: true
  });

  if (!token) {
    throw new Error("Google did not return an access token.");
  }

  return token;
}