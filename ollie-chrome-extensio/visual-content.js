/* DOM-only capture: never executes email HTML or fetches remote images. */
(() => {
  function rectJSON(r) {
    return { x: r.x, y: r.y, width: r.width, height: r.height };
  }
  function collect(message) {
    const candidates = [...document.querySelectorAll('[role="main"] .a3s')].filter(el => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden';
    });
    const bodies = message.sourceMessageId ? candidates.filter(el =>
      el.closest('[data-legacy-message-id]')?.getAttribute('data-legacy-message-id') === message.sourceMessageId
    ) : candidates;
    if (bodies.length !== 1) throw new Error('Select exactly one expanded message, or supply its Gmail message id.');
    const body = bodies[0];
    const sourceMessageId = body.closest('[data-legacy-message-id]')?.getAttribute('data-legacy-message-id');
    if (!sourceMessageId) throw new Error('Gmail message identity is unavailable.');
    const box = body.getBoundingClientRect();
    const regions = [];
    const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT);
    let node, visited = 0, truncated = false;
    while ((node = walker.nextNode())) {
      if (++visited > 10000 || regions.length >= 2000) { truncated = true; break; }
      if (!node.textContent.trim() || node.parentElement.closest('script,style,noscript')) continue;
      const text = node.textContent.slice(0, 10000);
      if (text.length !== node.textContent.length) truncated = true;
      let visibility = 'visible', reason = 'normal';
      // Resolve the nearest solid background, including inherited text color.
      const textStyle = getComputedStyle(node.parentElement);
      let solidBackground = null, decoratedBackground = false;
      for (let el = node.parentElement; el; el = el.parentElement) {
        const style = getComputedStyle(el);
        if (style.backgroundImage !== 'none') decoratedBackground = true;
        if (style.backgroundColor !== 'rgba(0, 0, 0, 0)' && style.backgroundColor !== 'transparent') {
          solidBackground = style.backgroundColor; break;
        }
      }
      if (!decoratedBackground && solidBackground === textStyle.color && textStyle.textShadow === 'none') {
        visibility = 'uncertain'; reason = 'unknown';
      }
      const range = document.createRange(); range.selectNodeContents(node);
      const r = range.getBoundingClientRect();
      for (let el = node.parentElement; el; el = el.parentElement) {
        const style = getComputedStyle(el);
        if (style.display === 'none' || ['hidden', 'collapse'].includes(style.visibility) ||
            Number(style.opacity) === 0 || Number.parseFloat(style.fontSize) === 0) {
          visibility = 'hidden'; reason = 'style'; break;
        }
        if ((Number(style.opacity) > 0 && Number(style.opacity) < .1) || style.clipPath !== 'none' || style.clip !== 'auto' || style.filter !== 'none' ||
            style.color === 'rgba(0, 0, 0, 0)') { visibility = 'uncertain'; reason = 'unknown'; }
        if (['hidden', 'clip', 'scroll', 'auto'].includes(style.overflowY) ||
            ['hidden', 'clip', 'scroll', 'auto'].includes(style.overflowX)) {
          const clip = el.getBoundingClientRect();
          if (r.left < clip.left || r.right > clip.right || r.top < clip.top || r.bottom > clip.bottom) {
            visibility = 'uncertain'; reason = 'clipped';
          }
        }
      }
      if (visibility !== 'hidden') {
        if (r.width <= 0 || r.height <= 0 || r.left < 0 || r.top < 0 ||
            r.right > innerWidth || r.bottom > innerHeight) {
          visibility = 'uncertain'; reason = 'offscreen';
        } else if (visibility === 'visible') {
          const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
          if (!top || !(node.parentElement === top || node.parentElement.contains(top))) {
            visibility = 'uncertain'; reason = 'occluded';
          }
        }
      }
      regions.push({ text, visibility, reason });
    }
    const imageElements = [...body.querySelectorAll('img')];
    if (imageElements.length > 100) truncated = true;
    const images = imageElements.slice(0, 100).flatMap(el => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 ? [{ rect: rectJSON(r), loaded: el.complete && el.naturalWidth > 0,
        alt: (el.alt || '').slice(0, 2000) }] : [];
    });
    const anchors = [...body.querySelectorAll('a[href]')];
    if (anchors.length > 1000) truncated = true;
    const links = anchors.slice(0, 1000).flatMap(el => {
      const r = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      if (!r.width || !r.height || style.visibility === 'hidden' || !el.innerText.trim()) return [];
      if (el.href.length > 8192 || el.innerText.length > 2000) truncated = true;
      return [{ text: el.innerText.slice(0, 2000), href: el.href.slice(0, 8192) }];
    });
    return { version: 1, capture_id: message.captureId, raw_sha256: message.rawSha256,
      source_message_id: sourceMessageId, body_rect: rectJSON(box),
      viewport_width: innerWidth, viewport_height: innerHeight,
      complete: !truncated && box.left >= 0 && box.top >= 0 && box.right <= innerWidth && box.bottom <= innerHeight &&
        regions.every(r => r.visibility !== 'uncertain') && images.every(i => i.loaded),
      truncated, regions, images, links };
  }
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (message?.type !== 'OLLIE_VISUAL_SNAPSHOT') return;
    try { respond({ snapshot: collect(message) }); }
    catch (error) { respond({ error: error.message }); }
  });
})();
