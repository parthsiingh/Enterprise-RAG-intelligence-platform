const byId = id => document.getElementById(id);
let key = '';
let offset = 0;
let permissions = [];
const pageSize = 25;
const status = message => { byId('status').textContent = message; };

async function api(path, options = {}) {
  const requestKey = key;
  const response = await fetch(`/api/v1${path}`, {
    ...options,
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' }
  });
  const data = await response.json();
  if (requestKey !== key) throw new Error('Workspace changed');
  if (!response.ok) {
    const error = new Error(data.error || 'Request failed');
    error.trace = data.trace;
    throw error;
  }
  return data;
}

async function load() {
  const { documents } = await api(`/documents?limit=${pageSize}&offset=${offset}`);
  const list = byId('documents');
  list.replaceChildren();
  for (const document of documents) {
    const item = window.document.createElement('li');
    const title = window.document.createElement('span');
    title.textContent = document.title;
    const remove = window.document.createElement('button');
    const actions = window.document.createElement('div');
    actions.className = 'row';
    const view = window.document.createElement('button');
    view.textContent = 'View source';
    view.className = 'secondary';
    view.addEventListener('click', async () => {
      try {
        const source = await api(`/documents/${document.id}/source`);
        displaySource(source);
      } catch (error) { clearSource(); status(error.message); }
    });
    remove.textContent = 'Delete';
    remove.className = 'secondary';
    remove.addEventListener('click', async () => {
      if (!window.confirm(`Delete ${document.title}?`)) return;
      try { await api(`/documents/${document.id}`, { method: 'DELETE' }); clearSource(); clearSearch(); clearResearch(); await load(); status('Record deleted.'); }
      catch (error) { status(error.message); }
    });
    actions.append(view);
    if (permissions.includes('delete')) actions.append(remove);
    item.append(title, actions);
    list.append(item);
  }
  if (!documents.length) {
    const empty = window.document.createElement('li');
    empty.textContent = 'No records on this page.';
    list.append(empty);
  }
  byId('previous').disabled = offset === 0;
  byId('next').disabled = documents.length < pageSize;
}

byId('connect').addEventListener('submit', async event => {
  event.preventDefault();
  key = byId('key').value.trim();
  byId('key').value = '';
  try {
    const tenant = await api('/me');
    const access = await api('/access');
    permissions = access.permissions;
    byId('upload').hidden = !permissions.includes('write');
    byId('add').hidden = !permissions.includes('write');
    offset = 0;
    await load();
    byId('tenant').textContent = `${tenant.name} · ${access.role}`;
    byId('connection').hidden = true;
    byId('registry').hidden = false;
    status('Workspace connected.');
  } catch (error) { key = ''; status(error.message); }
});
byId('disconnect').addEventListener('click', () => {
  key = '';
  permissions = [];
  byId('registry').hidden = true;
  byId('documents').replaceChildren();
  byId('tenant').textContent = '';
  byId('file').value = '';
  byId('title').value = '';
  byId('query').value = '';
  byId('question').value = '';
  byId('subquestions').value = '';
  clearSearch();
  clearResearch();
  clearSource();
  byId('connection').hidden = false;
  status('Disconnected.');
});

function clearSource() {
  byId('source-panel').hidden = true;
  byId('source-title').textContent = 'Source';
  byId('source-text').textContent = '';
}

function displaySource(source) {
  const quarantined = source.security_flags.length > 0;
  byId('source-title').textContent = `${source.filename} · ${quarantined ? 'quarantined source' : 'untrusted source'}`;
  byId('source-text').textContent = source.text;
  byId('source-panel').hidden = false;
  if (quarantined) status('Quarantined source. Review as untrusted content.');
}

function clearSearch() {
  byId('search-results-panel').hidden = true;
  byId('search-results').replaceChildren();
}

function clearResearch() {
  byId('research-results-panel').hidden = true;
  byId('research-answer').textContent = '';
  byId('research-findings').replaceChildren();
  byId('research-trace').replaceChildren();
}

function showTrace(trace) {
  const list = byId('research-trace');
  list.replaceChildren();
  for (const step of trace) {
    const item = document.createElement('li');
    const details = Object.entries(step).filter(([field]) => field !== 'stage')
      .map(([field, value]) => `${field.replaceAll('_', ' ')}: ${Array.isArray(value) ? value.join(' | ') : value}`);
    item.textContent = `${step.stage} — ${details.join(' · ')}`;
    list.append(item);
  }
}

byId('research').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.currentTarget.querySelector('button');
  button.disabled = true;
  clearResearch();
  const payload = { question: byId('question').value };
  const subquestions = byId('subquestions').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
  if (subquestions.length) payload.subquestions = subquestions;
  try {
    const response = await api('/research', { method: 'POST', body: JSON.stringify(payload) });
    const citations = new Map(response.citations.map(citation => [citation.citation_id, citation]));
    byId('research-answer').textContent = response.answer;
    for (const finding of response.findings) {
      const section = document.createElement('section');
      section.className = 'finding';
      const heading = document.createElement('h4');
      heading.textContent = finding.question;
      section.append(heading);
      if (!finding.citation_ids.length) {
        const message = document.createElement('p');
        message.textContent = 'Insufficient verified evidence.';
        section.append(message);
      }
      for (const id of finding.citation_ids) {
        const citation = citations.get(id);
        const label = document.createElement('strong');
        const quote = document.createElement('blockquote');
        const resolve = document.createElement('button');
        label.textContent = `${citation.filename} · untrusted source excerpt · chunk ${citation.ordinal + 1} · characters ${citation.start_offset}–${citation.end_offset}`;
        quote.textContent = citation.quote;
        resolve.className = 'secondary';
        resolve.textContent = 'Verify citation';
        resolve.addEventListener('click', async () => {
          try {
            const verified = await api(citation.url.slice('/api/v1'.length));
            byId('source-title').textContent = `${verified.filename} · verified excerpt`;
            byId('source-text').textContent = verified.quote;
            byId('source-panel').hidden = false;
            status('Citation verified against the current stored source.');
          } catch (error) { clearSource(); status(error.message); }
        });
        section.append(label, quote, resolve);
      }
      byId('research-findings').append(section);
    }
    showTrace(response.trace);
    byId('research-results-panel').hidden = false;
    status(response.answer);
  } catch (error) {
    if (error.trace) {
      byId('research-answer').textContent = error.message;
      showTrace(error.trace);
      byId('research-results-panel').hidden = false;
    }
    status(error.message);
  } finally { button.disabled = false; }
});

byId('search').addEventListener('submit', async event => {
  event.preventDefault();
  const button = event.currentTarget.querySelector('button');
  button.disabled = true;
  clearSearch();
  try {
    const response = await api('/search', { method: 'POST', body: JSON.stringify({
      query: byId('query').value, mode: byId('search-mode').value, limit: 5
    }) });
    const list = byId('search-results');
    for (const result of response.results) {
      const item = document.createElement('li');
      const title = document.createElement('strong');
      const details = document.createElement('small');
      const excerpt = document.createElement('p');
      title.textContent = `${result.rank}. ${result.filename}`;
      details.textContent = `Untrusted source excerpt · Chunk ${result.ordinal + 1} · Characters ${result.start_offset}–${result.end_offset} · Score ${result.score.toFixed(4)}`;
      excerpt.textContent = result.text;
      const view = document.createElement('button');
      view.textContent = 'View source';
      view.className = 'secondary';
      view.addEventListener('click', async () => {
        try {
          const source = await api(`/documents/${result.document_id}/source`);
          displaySource(source);
        } catch (error) { clearSource(); status(error.message); }
      });
      item.append(title, details, excerpt, view);
      list.append(item);
    }
    byId('search-results-panel').hidden = false;
    status(response.results.length ? `${response.results.length} source results.` : 'No matching source evidence.');
  } catch (error) { status(error.message); }
  finally { button.disabled = false; }
});

byId('close-source').addEventListener('click', clearSource);
byId('upload').addEventListener('submit', async event => {
  event.preventDefault();
  const file = byId('file').files[0];
  if (!file || file.size > 1024 * 1024) { status('Choose a file up to 1 MiB.'); return; }
  const uploadKey = key;
  const button = event.currentTarget.querySelector('button');
  button.disabled = true;
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (uploadKey !== key) return;
    let binary = '';
    for (const byte of bytes) binary += String.fromCharCode(byte);
    const result = await api('/ingestion', { method: 'POST', body: JSON.stringify({ filename: file.name, content_base64: btoa(binary) }) });
    byId('file').value = '';
    offset = 0;
    await load();
    if (result.security_flags.length) status(`Quarantined ${result.filename}; available for source inspection only.`);
    else status(result.duplicate ? `Already ingested: ${result.filename}` : `Ingested ${result.filename} into ${result.chunk_count} chunks.`);
  } catch (error) { status(error.message); }
  finally { button.disabled = false; }
});
byId('add').addEventListener('submit', async event => {
  event.preventDefault();
  try {
    await api('/documents', { method: 'POST', body: JSON.stringify({ title: byId('title').value }) });
    byId('title').value = '';
    offset = 0;
    await load();
    status('Record added.');
  } catch (error) { status(error.message); }
});
for (const [id, delta] of [['previous', -pageSize], ['next', pageSize]]) {
  byId(id).addEventListener('click', async () => {
    const previous = offset;
    offset = Math.max(0, offset + delta);
    try { await load(); } catch (error) { offset = previous; status(error.message); }
  });
}
