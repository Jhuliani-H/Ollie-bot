/* Called by the side panel after a user clicks Scan. activeTab is granted by the toolbar action. */
async function captureVisual(message) {
  const tab = await chrome.tabs.get(message.tabId);
  if (!tab.active || !tab.url?.startsWith('https://mail.google.com/')) throw new Error('Activate the Gmail tab first.');
  const captureId = crypto.randomUUID();
  const request = { type: 'OLLIE_VISUAL_SNAPSHOT', captureId,
    rawSha256: message.rawSha256, sourceMessageId: message.sourceMessageId };
  const before = await chrome.tabs.sendMessage(tab.id, request);
  if (before.error) throw new Error(before.error);
  const dataURL = await chrome.tabs.captureVisibleTab(tab.windowId, { format: 'png' });
  const active = await chrome.tabs.query({ active: true, windowId: tab.windowId });
  const after = await chrome.tabs.sendMessage(tab.id, request);
  if (active[0]?.id !== tab.id || after.error || JSON.stringify(before) !== JSON.stringify(after)) {
    throw new Error('Message or viewport changed during capture. Retry the scan.');
  }
  const snapshot = before.snapshot;
  const bitmap = await createImageBitmap(await (await fetch(dataURL)).blob());
  const sx = bitmap.width / snapshot.viewport_width, sy = bitmap.height / snapshot.viewport_height;
  const r = snapshot.body_rect;
  const left = Math.max(0, Math.floor(r.x * sx)), top = Math.max(0, Math.floor(r.y * sy));
  const right = Math.min(bitmap.width, Math.ceil((r.x + r.width) * sx));
  const bottom = Math.min(bitmap.height, Math.ceil((r.y + r.height) * sy));
  if (right <= left || bottom <= top) { bitmap.close(); throw new Error('Message body is outside the visible tab.'); }
  const canvas = new OffscreenCanvas(right - left, bottom - top);
  canvas.getContext('2d').drawImage(bitmap, left, top, right - left, bottom - top, 0, 0, right - left, bottom - top);
  bitmap.close();
  const bytes = new Uint8Array(await (await canvas.convertToBlob({ type: 'image/png' })).arrayBuffer());
  let binary = '';
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return { snapshot, screenshot: 'data:image/png;base64,' + btoa(binary) };
}
chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (message?.type !== 'OLLIE_CAPTURE_VISUAL') return;
  if (sender.tab) { respond({ error: 'Capture must be requested by the extension panel.' }); return; }
  captureVisual(message).then(respond).catch(error => respond({ error: error.message }));
  return true;
});
