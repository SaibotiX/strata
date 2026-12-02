// strata's interface: one page per address, each a view over the local API.

import {el, append, replace, bytes, day, age, plural, toast, copyButton} from './dom.js';
import {api, follow, enter, Locked} from './api.js';
import {Stack} from './stack.js';

const view = document.getElementById('view');
const params = new URLSearchParams(location.search);

const pages = [
  [/^\/$/, home],
  [/^\/search$/, search],
  [/^\/files$/, files],
  [/^\/file\/([0-9a-f]{64})$/, file],
  [/^\/memory$/, memory],
  [/^\/networks$/, networks],
  [/^\/settings$/, settings],
];

start();

async function start() {
  try {
    await enter();
    for (const link of document.querySelectorAll('.top nav a')) {
      if (link.pathname === location.pathname) link.setAttribute('aria-current', 'page');
    }
    for (const [pattern, page] of pages) {
      const match = pattern.exec(location.pathname);
      if (match) return await page(...match.slice(1));
    }
    replace(view, el('h1', {}, 'There is nothing at this address'), el('p', {}, el('a', {href: '/'}, 'Back to the start')));
  } catch (error) {
    fail(error);
  }
}

function fail(error) {
  if (error instanceof Locked) {
    replace(view, el('div', {class: 'gate'}, el('h1', {}, 'strata is locked'),
      el('p', {}, 'This browser has not been let in yet. Run "strata" in a terminal: ' +
        'it opens strata in your usual browser.'),
      el('p', {class: 'muted'}, 'To use strata in this browser instead, run "strata link" in a terminal and open the ' +
        'address it prints here.')));
    return;
  }
  if (error.name === 'AbortError') return;
  view.prepend(el('div', {class: 'notice bad', role: 'alert'}, error.message));
}

function title(text) {
  document.title = text ? text + ' · strata' : 'strata';
}

// Runs an action from a button and shows what went wrong in words.
async function act(button, action) {
  if (button) button.disabled = true;
  try {
    await action();
  } catch (error) {
    if (error instanceof Locked) fail(error);
    else toast(error.message);
  } finally {
    if (button) button.disabled = false;
  }
}

// ---- start page

async function home() {
  title('');
  const list = await api('/api/networks');
  const stack = new Stack(list);
  stack.idle();
  const picker = el('input', {type: 'file', hidden: true, onchange: () => picker.files[0] && addFile(picker.files[0], drop)});
  const drop = el('div', {class: 'drop'},
    el('p', {}, 'Or drop a file here. strata works out every name it goes by and asks who still has exactly these bytes.'),
    el('p', {}, el('button', {class: 'quiet', type: 'button', onclick: () => picker.click()}, 'Choose a file'), picker),
    el('p', {class: 'small'}, 'The file stays on this computer: it is read once to compute its names.'));
  drop.addEventListener('dragover', (event) => { event.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (event) => {
    event.preventDefault();
    drop.classList.remove('over');
    if (event.dataTransfer.files[0]) addFile(event.dataTransfer.files[0], drop);
  });
  replace(view,
    el('section', {class: 'hero'},
      el('h1', {}, 'Name one thing. Every network answers.'),
      el('p', {}, 'Each generation of the internet invented its own way to find a thing. strata asks them all at once, ' +
        'and remembers which of them still remember.'),
      el('form', {class: 'ask', action: '/search', method: 'get', role: 'search'},
        el('input', {name: 'q', type: 'search', placeholder: 'Name a thing', 'aria-label': 'Name a thing to find', autofocus: true, required: true}),
        el('button', {type: 'submit'}, 'Ask')),
      drop),
    el('div', {class: 'section-title'}, el('h2', {}, 'The layers'),
      el('span', {class: 'muted'}, 'Newest on top. ', el('a', {href: '/networks'}, 'Switch them on or off'))),
    stack.root);
}

async function addFile(chosen, drop) {
  drop.classList.add('busy');
  replace(drop, el('p', {}, 'Reading ' + chosen.name + ' (' + bytes(chosen.size) + ') to compute its names…'));
  try {
    const added = await api('/api/files?label=' + encodeURIComponent(chosen.name), {method: 'POST', body: chosen});
    location.assign('/file/' + added.id + '?ask=1');
  } catch (error) {
    drop.classList.remove('busy');
    replace(drop, el('p', {}, error.message), el('p', {}, el('a', {href: '/'}, 'Try another file')));
  }
}

// ---- asking by words

async function search() {
  const words = (params.get('q') || '').trim();
  title(words);
  const box = document.querySelector('.top .ask input');
  box.value = words;
  if (!words) {
    replace(view, el('h1', {}, 'Name a thing'), el('p', {class: 'muted'}, 'Type what you are looking for in the box above.'));
    box.focus();
    return;
  }
  const stack = new Stack(await api('/api/networks'));
  replace(view, el('div', {class: 'section-title'}, el('h1', {}, words)), stack.root);
  await follow('/api/search?q=' + encodeURIComponent(words), (event) => stack.event(event));
}

// ---- the library

async function files() {
  title('Your files');
  const [list, nets] = await Promise.all([api('/api/files'), api('/api/networks')]);
  const names = new Map(nets.map((n) => [n.manifest.id, n.manifest.name]));
  const path = el('input', {type: 'text', placeholder: '/path/to/song.flac', 'aria-label': 'Path of a file on this computer'});
  const add = el('form', {class: 'row', onsubmit: (event) => {
    event.preventDefault();
    act(event.submitter, async () => {
      const added = await api('/api/files/path', {method: 'POST', body: {path: path.value}});
      location.assign('/file/' + added.id + '?ask=1');
    });
  }}, path, el('button', {type: 'submit'}, 'Follow this file'));
  const body = el('tbody');
  for (const f of list) {
    const dots = el('span', {class: 'dots'});
    for (const st of f.standings) {
      const label = (names.get(st.network) || st.network) + ': ' +
        (st.evidence === 'found' ? 'remembers it' : st.evidence === 'nothing' ? 'not here' : 'no copy seen');
      dots.append(el('span', {class: 'dot', title: label, 'aria-label': label, role: 'img', data: {evidence: st.evidence || ''}}));
    }
    body.append(el('tr', {}, el('td', {}, el('a', {href: '/file/' + f.id}, f.label)), el('td', {}, bytes(f.size)),
      el('td', {}, day(f.added_at)), el('td', {}, f.standings.length ? dots : el('span', {class: 'muted'}, 'not asked yet'))));
  }
  replace(view, el('h1', {}, 'Your files'),
    el('p', {class: 'muted'}, 'Files you asked strata to follow. It asks the networks about each of them again from time to time.'),
    list.length ? el('div', {class: 'card'}, el('table', {}, el('thead', {}, el('tr', {},
      el('th', {}, 'File'), el('th', {}, 'Size'), el('th', {}, 'Followed since'), el('th', {}, 'Networks'))), body))
      : el('div', {class: 'notice'}, 'No files yet. Drop one on the ', el('a', {href: '/'}, 'start page'), ' or give its path below.'),
    el('div', {class: 'card'}, el('h2', {}, 'Follow a file by its path'),
      el('p', {class: 'muted small'}, 'For large files this is quicker than dropping them into the browser.'), add));
}

async function file(id) {
  const [detail, nets] = await Promise.all([api('/api/files/' + id), api('/api/networks')]);
  title(detail.label);
  const stack = new Stack(nets, {byBytes: true});
  const again = el('button', {type: 'button', onclick: () => ask(true)}, 'Ask the networks now');
  let current = detail;

  async function ask(fresh) {
    again.disabled = true;
    stack.clear();
    try {
      await follow('/api/files/' + id + '/survey' + (fresh ? '?fresh=1' : ''), (event) => stack.event(event));
      current = await api('/api/files/' + id);
      showLeads(); // a link this survey checked no longer reads "Not checked yet"
    } catch (error) {
      if (error instanceof Locked) return fail(error);
      toast(error.message);
    } finally {
      again.disabled = false;
    }
  }

  const names = el('tbody');
  for (const n of detail.passport) {
    const forms = el('ul', {class: 'forms'});
    for (const f of n.forms || []) forms.append(el('li', {}, f.where + ': ', el('span', {class: 'mono'}, f.text), ' ', copyButton(f.text)));
    names.append(el('tr', {}, el('th', {scope: 'row'}, n.label), el('td', {class: 'value'}, n.value, ' ', copyButton(n.value), forms)));
  }
  const byName = el('input', {type: 'checkbox', class: 'switch', checked: detail.by_name, onchange: () => act(null, async () => {
    await api('/api/files/' + id, {method: 'PUT', body: {by_name: byName.checked}});
  })});
  // The links the user gave: who learns each, whether anyone has answered about it, and
  // the way to take it back.
  const called = new Map(nets.map((n) => [n.manifest.id, n.manifest.name]));
  const passesOn = new Set(nets.filter((n) => n.manifest.shares_leads).map((n) => n.manifest.id));
  const who = (ids) => ids.map((i) => called.get(i) || i).join(', ');
  const given = el('ul', {class: 'sightings'});
  async function changeLeads(button, change, done) {
    await act(button, async () => {
      const told = await change();
      current = await api('/api/files/' + id);
      showLeads();
      // While a survey is being followed its answers are what the stack shows: the record
      // drawn into it would stand beside them, every copy twice.
      if (!again.disabled) stack.ledger(current);
      toast(done(told));
    });
  }
  function showLeads() {
    stack.links = new Set(current.leads.map((lead) => lead.link));
    replace(given, current.leads.map((lead) => {
      const facts = el('div', {class: 'sighting-facts'},
        el('span', {}, lead.checked ? 'A network has answered about it' : 'Not checked yet'),
        lead.told.length ? el('span', {}, 'Told to ' + who(lead.told)) : null,
        lead.withheld.length ? el('span', {}, 'Not told to ' + who(lead.withheld)) : null);
      // Networks that would tell the link to someone other than its own host get it only
      // when the user says so, link by link.
      const others = [...lead.withheld, ...lead.told.filter((i) => passesOn.has(i))];
      if (others.length) {
        const pass = el('input', {type: 'checkbox', checked: lead.shared, onchange: () => changeLeads(pass,
          () => api('/api/files/' + id + '/leads', {method: 'POST', body: {link: lead.link, shared: pass.checked}}),
          (told) => told.shared ? who(others) + ' will be told this link.' : who(others) + ' will not be told this link again.')});
        facts.append(el('label', {class: 'check'}, pass, el('span', {}, 'Also ask ' + who(others) +
          ' (not the link\'s own host: ' + (others.length === 1 ? 'it learns' : 'they learn') + ' the link)')));
      }
      facts.append(el('button', {class: 'link', type: 'button', onclick: (event) => changeLeads(event.target,
        () => api('/api/files/' + id + '/leads', {method: 'DELETE', body: {link: lead.link}}),
        () => 'Taken back. Nobody is asked about that link again, and the copies it led to are forgotten.')}, 'Take back'));
      return el('li', {class: 'sighting'}, el('div', {class: 'locator'}, lead.link), facts);
    }));
  }
  showLeads();
  const link = el('input', {type: 'url', placeholder: 'https://example.org/' + detail.label, 'aria-label': 'A link where this file lives'});
  const leads = el('form', {class: 'row', onsubmit: (event) => {
    event.preventDefault();
    changeLeads(event.submitter, async () => {
      const told = await api('/api/files/' + id + '/leads', {method: 'POST', body: {link: link.value}});
      link.value = '';
      return told;
    }, (told) => 'Noted. The link is checked the next time the networks are asked.' +
      (told.withheld.length ? ' ' + who(told.withheld) + ' would learn it and is only asked if you allow that.' : ''));
  }}, link, el('button', {class: 'quiet', type: 'submit'}, 'Add link'));

  replace(view,
    el('div', {class: 'spread'}, el('h1', {}, detail.label),
      el('span', {class: 'muted'}, bytes(detail.size) + ' · followed since ' + day(detail.added_at))),
    el('div', {class: 'section-title'}, el('h2', {}, 'Who has exactly these bytes'), again,
      el('button', {class: 'quiet', type: 'button', onclick: () => stack.ledger(current)}, 'Show what is on record')),
    stack.root,
    el('div', {class: 'section-title'}, el('h2', {}, 'Passport'), el('span', {class: 'muted'}, 'Every name these bytes go by')),
    el('div', {class: 'card'},
      el('table', {}, names),
      detail.lacks.length ? el('div', {class: 'notice'}, 'Not computed for this file yet: ' + detail.lacks.join('; ') + '. ' +
        'These names need the file\'s bytes, and strata has not read them since it learned to compute them. ' +
        (detail.path ? 'It reads the file again at ' + detail.path + ' each time it starts, as long as it lies there unchanged. Or add the file again.'
          : 'Add the file again to compute them.')) : null,
      el('p', {class: 'small'}, 'All names in one link other programs accept: ', copyButton(detail.magnet, 'Copy magnet link'))),
    el('div', {class: 'card'}, el('h2', {}, 'What networks may be told'),
      el('label', {class: 'check'}, byName, el('span', {}, 'Also ask by file name')),
      el('p', {class: 'muted small'}, 'Some networks, Usenet among them, cannot be asked by a hash, only by name. ' +
        'A hash tells a stranger nothing; a name does. Switch this off for a file whose name is private: ' +
        'what is made from that name, as a BitTorrent infohash is, then stays on this computer too.'),
      el('h3', {}, 'Do you know where a copy lives?'),
      el('p', {class: 'muted small'}, 'Give the link and strata will keep checking whether that copy is still there. ' +
        'Every network that can check such a link is asked; one that would tell the link to somebody else, only if you allow it. ' +
        'A link is kept and shown here as you give it, with a password or a key if it carries one.'),
      leads, given),
    el('p', {}, el('button', {class: 'danger', type: 'button', onclick: (event) => act(event.target, async () => {
      if (!confirm('Stop following "' + detail.label + '" and forget everything recorded about it?')) return;
      await api('/api/files/' + id, {method: 'DELETE'});
      location.assign('/files');
    })}, 'Stop following this file')));

  if (params.get('ask') === '1') {
    history.replaceState(null, '', location.pathname); // a reload or bookmark must not ask again
    await ask(false);
  } else {
    stack.ledger(detail);
  }
}

// ---- memory

async function memory() {
  title('Memory');
  const [measures, nets] = await Promise.all([api('/api/measures'), api('/api/networks')]);
  const byId = new Map(measures.map((m) => [m.network, m]));
  const cards = [];
  for (const n of [...nets].reverse()) {
    const m = byId.get(n.manifest.id);
    if (!m) {
      cards.push(el('div', {class: 'card'}, el('h2', {}, n.manifest.name), el('p', {class: 'muted'}, 'Nothing measured yet.')));
      continue;
    }
    const share = m.asked ? Math.round(100 * m.remembered / m.asked) : 0;
    cards.push(el('div', {class: 'card'}, el('h2', {}, n.manifest.name),
      el('p', {}, 'Remembers ' + m.remembered + ' of ' + plural(m.asked, 'file') + ' it could be asked about.'),
      el('div', {class: 'meter', role: 'img', 'aria-label': share + ' percent remembered'}, el('span', {vars: {width: share + '%'}})),
      m.forgotten ? el('p', {}, 'Forgot ' + plural(m.forgotten, 'file') + ', after keeping them for about ' +
        plural(Math.round(m.kept_days), 'day') + ' (the median, from the first time strata saw them to the last).') : null,
      day(m.oldest_born) ? el('p', {}, 'Oldest copy: ' + m.oldest_label + ', there since ' + day(m.oldest_born) +
        ' (' + age(m.oldest_born) + '). ' + (m.oldest_witnessed ? 'An archive took the copy on that day and recorded the date itself.'
          : 'That date is a claim: nobody recorded it when it happened.')) : null));
  }
  replace(view, el('h1', {}, 'Memory'),
    el('p', {class: 'muted'}, 'What the networks remember of your files, measured each time strata asks. ' +
      'Only clear answers count: a network that could not be asked is never counted as having forgotten.'),
    measures.length ? null : el('div', {class: 'notice'}, 'Nothing has been measured yet. Follow a file from the ',
      el('a', {href: '/'}, 'start page'), ' and strata starts keeping track.'),
    cards);
}

// ---- networks

function field(f, value, secretSet) {
  if (f.kind === 'toggle') {
    return el('label', {class: 'check'}, el('input', {type: 'checkbox', class: 'switch', name: f.key, checked: (value ?? f.default) === 'true'}),
      el('span', {}, f.label, f.help ? el('span', {class: 'help muted small'}, ' ' + f.help) : null));
  }
  const input = el('input', {
    name: f.key,
    type: f.kind === 'secret' ? 'password' : f.kind === 'number' ? 'number' : 'text',
    value: f.kind === 'secret' ? '' : (value ?? ''),
    placeholder: f.kind === 'secret' ? (secretSet ? 'saved; type to replace it' : '') : (f.default || ''),
    autocomplete: f.kind === 'secret' ? 'new-password' : 'off',
  });
  return el('label', {class: 'field'}, el('span', {}, f.label + (f.required ? ' (needed)' : '')), input,
    f.help ? el('span', {class: 'help'}, f.help) : null);
}

// Reads a form into the values to send: a secret left empty is left as it is.
function read(form, fields) {
  const values = {};
  for (const f of fields) {
    const input = form.elements[f.key];
    if (!input) continue;
    if (f.kind === 'toggle') values[f.key] = String(input.checked);
    else if (f.kind !== 'secret' || input.value !== '') values[f.key] = input.value;
  }
  return values;
}

async function networks() {
  title('Networks');
  const list = await api('/api/networks');
  replace(view, el('h1', {}, 'Networks'),
    el('p', {class: 'muted'}, 'Every network strata can ask, newest first. Switch off any you do not want asked; ' +
      'sign in where a network needs an account.'),
    [...list].reverse().map((n) => networkCard(n)), addNetworkCard());
  if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
}

// A network can be added as a plugin file. strata first shows what the file says it is and
// what it would be allowed to contact; nothing is installed before the user agrees.
function addNetworkCard() {
  const box = el('div');
  const picker = el('input', {type: 'file', accept: '.wasm,application/wasm', hidden: true,
    onchange: () => picker.files[0] && act(null, () => offer(picker.files[0]))});
  async function offer(chosen) {
    replace(box, el('p', {class: 'muted'}, 'Looking at ' + chosen.name + '…'));
    let o;
    try {
      o = await api('/api/plugins/inspect', {method: 'POST', body: chosen});
    } catch (error) {
      replace(box);
      throw error;
    }
    const m = o.manifest;
    replace(box, el('div', {class: 'notice'},
      el('h3', {}, m.name + ' ' + m.version, ' ', el('span', {class: 'muted small'}, 'since ' + m.born)),
      el('p', {}, m.summary), el('p', {class: 'muted small'}, 'It says about itself: ' + m.exposure),
      el('p', {}, 'If you add it, it may contact:'), el('ul', {}, o.grants.map((g) => el('li', {}, g))),
      el('p', {class: 'small'}, 'It runs in a sandbox. It cannot read your files, and it cannot reach this computer ' +
        'or your home network unless that is listed above.'),
      o.replaces ? el('p', {}, el('strong', {}, 'It replaces ' + o.replaces + ' and takes over its saved settings and logins.')) : null,
      el('p', {class: 'muted small'}, 'Fingerprint of this file: ', el('span', {class: 'mono'}, o.hash)),
      el('div', {class: 'row'},
        el('button', {type: 'button', onclick: (event) => act(event.target, async () => {
          await api('/api/plugins?hash=' + o.hash, {method: 'POST', body: chosen});
          location.assign('/networks#' + m.id);
          location.reload();
        })}, 'Add this network'),
        el('button', {class: 'quiet', type: 'button', onclick: () => replace(box)}, 'Cancel'))));
  }
  return el('section', {class: 'card'}, el('h2', {}, 'Add a network'),
    el('p', {}, 'Anyone can teach strata a new network by writing a plugin: one file, which you can pass on like any other. ' +
      'Add only plugins from people you have reason to trust.'),
    el('p', {}, el('button', {class: 'quiet', type: 'button', onclick: () => picker.click()}, 'Choose a plugin file'), picker), box);
}

function networkCard(n) {
  const m = n.manifest;
  const card = el('section', {class: 'card', id: m.id});
  const redraw = (next) => card.replaceWith(networkCard(next));
  const put = (body) => api('/api/networks/' + m.id, {method: 'PUT', body});
  const result = el('div');

  const power = el('input', {type: 'checkbox', class: 'switch', checked: !n.off, 'aria-label': 'Ask ' + m.name,
    onchange: () => act(null, async () => redraw(await put({off: !power.checked})))});
  const can = [];
  if (m.search) can.push('searched by words');
  const keys = (m.locate || []).map((k) => k === 'label' ? 'file name' : k);
  if (keys.length) can.push('asked for exact bytes by ' + keys.join(', '));
  append(card,
    el('div', {class: 'spread'}, el('h2', {}, m.name, ' ', el('span', {class: 'muted small'}, 'since ' + m.born),
      n.community ? [' ', el('span', {class: 'chip', title: 'Fingerprint: ' + n.hash}, 'added by you')] : null), power),
    el('p', {}, m.summary),
    el('p', {class: 'muted small'}, 'Can be ' + can.join(' and ') + '. ' + m.exposure),
    !n.off && !n.ready ? el('div', {class: 'notice'}, n.missing) : null);

  if ((m.settings || []).length) {
    const form = el('form', {class: 'fields', onsubmit: (event) => {
      event.preventDefault();
      act(event.submitter, async () => { redraw(await put({values: read(form, m.settings)})); toast('Saved.'); });
    }}, m.settings.map((f) => field(f, n.values[f.key], n.secret_set[f.key])),
      el('div', {class: 'row'}, el('button', {type: 'submit'}, 'Save')));
    card.append(form);
  }

  for (const kind of m.sources || []) {
    const rows = n.sources.filter((s) => s.kind === kind.kind);
    // Rows of a kind are told apart by what the user must enter, such as an address. A kind
    // that asks for nothing is one service: it can be switched, but there is no second one.
    const many = kind.fields.some((f) => f.required);
    const saveRow = (row, body) => api('/api/networks/' + m.id + '/sources', {method: 'POST',
      body: {id: row.id, kind: kind.kind, name: row.built_in ? row.name : '', ...body}});
    if (many) {
      card.append(el('h3', {class: 'section-title'}, kind.name), kind.summary ? el('p', {class: 'muted small'}, kind.summary) : null);
    }
    const sourceForm = (row) => {
      // The switch of a row takes effect at once; only typed values wait for "Save".
      const on = el('input', {type: 'checkbox', class: 'switch', checked: !row.off, 'aria-label': 'Use ' + (row.name || kind.name),
        onchange: () => act(null, async () => redraw(await saveRow(row, {off: !on.checked, values: {}})))});
      const form = el('form', {class: 'fields source', onsubmit: (event) => {
        event.preventDefault();
        act(event.submitter, async () => {
          redraw(await saveRow(row, {off: row.id ? !on.checked : false, values: read(form, kind.fields)}));
          toast('Saved.');
        });
      }},
        el('label', {class: 'check'}, row.id ? on : null, el('strong', {}, row.name || 'New: ' + kind.name),
          row.id && !row.complete ? el('span', {class: 'chip', data: {tone: 'warn'}}, 'not finished') : null),
        !many && kind.summary ? el('p', {class: 'muted small'}, kind.summary) : null,
        kind.fields.map((f) => field(f, row.values[f.key], row.secret_set[f.key])),
        kind.fields.length ? el('div', {class: 'row'}, el('button', {type: 'submit'}, row.id ? 'Save' : 'Add'),
          row.id && !row.built_in ? el('button', {class: 'danger', type: 'button', onclick: (event) => act(event.target, async () => {
            redraw(await api('/api/networks/' + m.id + '/sources/' + row.id, {method: 'DELETE'}));
          })}, 'Remove') : null) : null);
      return form;
    };
    rows.forEach((row) => card.append(sourceForm(row)));
    if (many) {
      const adder = el('button', {class: 'quiet', type: 'button', onclick: () => {
        adder.replaceWith(sourceForm({id: '', name: '', off: false, built_in: false, complete: false, values: {}, secret_set: {}}));
      }}, '+ ' + kind.name);
      card.append(el('p', {}, adder));
    }
  }

  // A server that makes its own certificate is known by the first one it showed. Only the
  // user can say that another one is the server's too: by having the network forget. The
  // line is written anew after "Test it", which may have taken a server's first certificate.
  const trust = el('div');
  const knows = (count) => replace(trust, count ? el('p', {class: 'muted small'},
    m.name + ' knows ' + plural(count, 'server') + ' by a certificate of the server\'s own making, and refuses a server that shows another one before the first has ended. ',
    el('button', {class: 'quiet', type: 'button', onclick: (event) => act(event.target, async () => {
      if (!confirm('Have ' + m.name + ' forget the certificates it knows? Whatever certificate each server shows next is then taken as its own.')) return;
      knows((await api('/api/networks/' + m.id + '/certificates', {method: 'DELETE'})).certificates);
      toast('Forgotten.');
    })}, count === 1 ? 'Forget it' : 'Forget them')) : null);
  knows(n.certificates);
  card.append(trust);

  card.append(el('div', {class: 'row'}, el('button', {class: 'quiet', type: 'button', onclick: (event) => act(event.target, async () => {
    replace(result, el('p', {class: 'muted'}, 'Trying…'));
    const check = await api('/api/networks/' + m.id + '/check', {method: 'POST'});
    // A check can end without a failure and without having asked everybody: a row that
    // strata asked a moment ago is left alone for a while, and its line says for how long.
    const rested = check.ok && (check.message || check.sources.length);
    replace(result,
      el('div', {class: 'notice' + (rested ? '' : check.ok ? ' good' : ' bad')},
        rested ? (check.message || 'Nothing failed, and not everybody was asked again so soon.')
          : check.ok ? 'It works.' : (check.message || 'Something does not work yet.'),
        check.sources.map((s) => el('p', {}, s.source_name ? s.source_name + ': ' + s.message : s.message))),
      check.trace.length ? el('details', {class: 'trace'}, el('summary', {}, 'Show the conversation'), el('pre', {}, check.trace.join('\n'))) : null);
    knows(((await api('/api/networks')).find((other) => other.manifest.id === m.id) || n).certificates);
  })}, 'Test it'),
    n.community ? el('button', {class: 'danger', type: 'button', onclick: (event) => act(event.target, async () => {
      if (!confirm('Remove the network "' + m.name + '"? Its settings are kept in case you add it again.')) return;
      await api('/api/plugins/' + m.id, {method: 'DELETE'});
      card.remove();
    })}, 'Remove this network') : null), result);
  return card;
}

// ---- strata itself

async function settings() {
  title('Settings');
  const status = await api('/api/status');
  const days = el('input', {type: 'number', min: '0', value: status.recheck_days, name: 'days'});
  const theme = el('select', {name: 'theme'}, el('option', {value: ''}, 'Built-in'),
    status.themes.map((name) => el('option', {value: name, selected: name === status.theme}, name)));
  replace(view, el('h1', {}, 'Settings'),
    el('form', {class: 'card fields', onsubmit: (event) => {
      event.preventDefault();
      act(event.submitter, async () => {
        await api('/api/settings', {method: 'PUT', body: {recheck_days: Number(days.value), theme: theme.value}});
        location.reload();
      });
    }},
      el('label', {class: 'field'}, el('span', {}, 'Ask about each of your files again every … days'), days,
        el('span', {class: 'help'}, '0 switches this off. Files are only checked while strata is running.')),
      el('label', {class: 'field'}, el('span', {}, 'Look'), theme,
        el('span', {class: 'help'}, 'A look is a .css file in the "themes" folder inside ' + status.dir + '.')),
      el('div', {class: 'row'}, el('button', {type: 'submit'}, 'Save'))),
    el('div', {class: 'card'}, el('h2', {}, 'Search from the address bar'),
      el('p', {}, 'In Firefox, right-click the address bar while this page is open and choose "Add strata". ' +
        'After that, type @strata and what you are looking for, or make strata your default search engine in the browser settings.')),
    el('div', {class: 'card'}, el('h2', {}, 'About'),
      el('p', {}, 'strata ' + status.version + '. Everything it knows is in ', el('span', {class: 'mono'}, status.dir), '.'),
      status.problems?.length ? el('div', {class: 'notice bad'}, 'Problems in the background:', status.problems.map((p) => el('p', {}, p))) : null,
      el('p', {}, el('button', {class: 'danger', type: 'button', onclick: (event) => act(event.target, async () => {
        await api('/api/quit', {method: 'POST'});
        replace(view, el('div', {class: 'gate'}, el('h1', {}, 'strata has stopped'), el('p', {}, 'You can close this window.')));
      })}, 'Stop strata'))));
}
