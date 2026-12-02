// Talking to strata on this computer. The session token lives in this origin's own storage
// and is sent as a header; no other page, on any port, can read or send it.

const TOKEN = 'strata.token';

export class Locked extends Error {}

// The launcher opens strata with a one-time code after '#'. It is exchanged for the session
// token here and removed from the address at once, so it never lingers in the history.
export async function enter() {
  const match = /^#enter=([0-9a-f]+)$/.exec(location.hash);
  if (!match) return;
  history.replaceState(null, '', location.pathname + location.search);
  const response = await fetch('/api/enter', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({code: match[1]}),
  });
  if (response.ok) localStorage.setItem(TOKEN, (await response.json()).token);
}

function headers(extra = {}) {
  return {...extra, Authorization: 'Bearer ' + (localStorage.getItem(TOKEN) || '')};
}

async function failure(response) {
  if (response.status === 401) return new Locked('locked');
  let message = 'strata answered with an error (' + response.status + ').';
  try {
    message = (await response.json()).error || message;
  } catch { /* not JSON: keep the plain message */ }
  return new Error(message);
}

// api('/api/files') reads; api('/api/files/x', {method: 'DELETE'}) changes;
// body is sent as JSON unless it is a File or Blob, which is sent as it is.
export async function api(path, {method = 'GET', body} = {}) {
  const raw = body instanceof Blob;
  const response = await fetch(path, {
    method,
    headers: headers(body !== undefined && !raw ? {'Content-Type': 'application/json'} : {}),
    body: body === undefined ? undefined : raw ? body : JSON.stringify(body),
  });
  if (!response.ok) throw await failure(response);
  return response.json();
}

// Follows a survey: calls onEvent for every event as it happens and returns after the last.
export async function follow(path, onEvent, signal) {
  const response = await fetch(path, {headers: headers(), signal});
  if (!response.ok) throw await failure(response);
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let pending = '';
  for (;;) {
    const {value, done} = await reader.read();
    if (done) break;
    pending += value;
    let end;
    while ((end = pending.indexOf('\n')) >= 0) {
      const line = pending.slice(0, end);
      pending = pending.slice(end + 1);
      if (line.trim()) onEvent(JSON.parse(line));
    }
  }
}
