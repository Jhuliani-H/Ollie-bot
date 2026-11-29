const form = document.getElementById('upload-form');
const button = document.getElementById('run');
const status = document.getElementById('status');
const results = document.getElementById('results');
const labels = {visual_capture:'Capture coverage', visual_text_match:'Displayed and extracted words',
  visual_hidden_text:'Hidden words', visual_link_target:'Link destinations', visual_image_text:'Words in the picture'};
const statuses = {pass:'AGREES', warn:'REVIEW', info:'NOTE', unavailable:'NOT CHECKED'};
const ocrMessages = {ok:'Picture reading completed.', timeout:'Picture reading took too long and was stopped.',
  invalid_image:'The picture could not be read.',
  unavailable:'Picture reading is unavailable. Check that Tesseract and its English language data are installed.'};
form.addEventListener('submit', async event => {
  event.preventDefault();
  const file = document.getElementById('email').files[0];
  if (!file) return;
  button.disabled = true;
  results.hidden = true;
  status.className = '';
  status.textContent = 'Rendering your email and comparing text… This may take a few seconds.';
  try {
    const body = new FormData(); body.append('file', file);
    const response = await fetch('/v1/visual-demo', {method:'POST', body});
    const data = await response.json();
    if (!response.ok) throw new Error(data.error?.message || 'The comparison could not be completed.');
    document.getElementById('subject').textContent = data.subject || 'Email comparison';
    document.getElementById('scope').textContent = `${data.complete ? 'Full preview body captured.' : 'Partial preview: some content could not be checked.'} Blocked or unsupported images: ${data.blocked_images}.`;
    document.getElementById('preview').src = data.preview;
    document.getElementById('parsed').textContent = data.parsed_text || 'No body text was extracted.';
    document.getElementById('hidden-text').textContent = data.hidden_text || 'No hidden text was extracted.';
    document.getElementById('ocr-status').textContent = data.ocr_status === 'ok' && data.ocr_complete === false
      ? 'Picture reading stopped early: only part of the picture was read.'
      : ocrMessages[data.ocr_status] || 'Picture reading: ' + data.ocr_status + '.';
    document.getElementById('ocr-text').textContent = data.ocr_text || 'No words were read from the picture.';
    document.getElementById('notes').textContent = data.notes;
    const findings = document.getElementById('findings'); findings.replaceChildren();
    for (const row of data.evidence) {
      const card = document.createElement('article'); card.className = 'finding';
      const badge = document.createElement('span'); badge.className = 'badge ' + row.result;
      badge.textContent = statuses[row.result] || row.result;
      const title = document.createElement('strong'); title.textContent = labels[row.check] || 'Visual check';
      const description = document.createElement('p'); description.textContent = row.summary;
      card.append(badge, title, description);
      if (row.excerpt) {
        const details = document.createElement('details'); const summary = document.createElement('summary');
        summary.textContent = 'Show supporting text'; const text = document.createElement('pre');
        text.textContent = row.excerpt; details.append(summary, text); card.append(details);
      }
      findings.append(card);
    }
    results.hidden = false;
    status.textContent = data.evidence.some(row => row.result === 'warn')
      ? 'Comparison complete. Review the differences below.' : 'Comparison complete. Read the coverage and findings below.';
  } catch (error) {
    status.className = 'error'; status.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
