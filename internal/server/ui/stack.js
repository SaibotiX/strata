// The stack of layers: one layer per network, the newest on top and the oldest at the
// bottom, as sediment lies. A survey's events and a file's ledger are both shown with it.

import {el, append, bytes, day, age, plural, canOpen, external, copyButton, save, toast} from './dom.js';
import {api} from './api.js';

const failures = {
  auth: 'login refused', unreachable: 'unreachable', busy: 'asked to wait', timeout: 'took too long',
  setup: 'needs setup', crash: 'plugin fault', unsupported: 'cannot answer this', failed: 'failed',
  paced: 'not asked again so soon',
};
// A network that needs setup, or that strata itself leaves alone for a while, has not
// failed anybody: it says so calmly.
const calm = (reason) => reason === 'setup' || reason === 'paced';
const skips = {
  off: 'off', setup: 'needs setup', busy: 'resting', unsupported: 'not by words',
  'no-name': 'cannot be asked', unattended: 'waits for you', failed: 'failed',
};

// What the chip of a layer says, and in which tone.
function chip(state, byBytes) {
  switch (state.outcome) {
    case 'asking': return ['asking', 'busy'];
    case 'found': {
      const parts = [byBytes ? plural(state.found, 'copy', 'copies') : plural(state.found, 'result')];
      if (state.said) parts.push(state.said + ' on hearsay');
      if (state.by_name) parts.push(state.by_name + ' by name only');
      if (state.gone) parts.push(state.gone + ' gone');
      return [parts.join(' · '), 'good'];
    }
    case 'nothing': return [state.gone ? plural(state.gone, 'copy', 'copies') + ' gone' : 'not here', 'bad'];
    case 'unsure':
      if (!byBytes) return ['no results', ''];
      if (state.said) return [state.said + ' said to be here', 'warn'];
      if (state.by_name) return [state.by_name + ' by name only', 'warn'];
      if (state.other) return [plural(state.other, 'copy', 'copies') + ' of other bytes', ''];
      return [state.gone ? 'no copy seen · ' + state.gone + ' gone' : 'no copy seen', ''];
    case 'failed': return [failures[state.reason] || 'failed', calm(state.reason) ? '' : 'bad'];
    case 'skipped': return [skips[state.reason] || 'not asked', ''];
    default: return [state.outcome || '', ''];
  }
}

// A layer shows this many entries at first, so that every layer of a survey stays in view
// when one of them has much to say.
const PREVIEW = 5;

const matches = {
  exact: ['the same bytes', 'good'], probable: ['probably the same', 'warn'],
  said: ['said to be the same bytes', 'warn'], name: ['same name only', ''], different: ['different bytes', 'bad'],
};

// What the chip of a copy says, in which tone, and what it explains when pointed at. Names
// that agree are worded by whose word that is: a copy on hearsay is "said", and never counts.
function verdict(match, proof) {
  const [label, tone] = matches[match];
  if (match === 'said') {
    return [label, tone, 'Somebody other than its holder says that the bytes there are your file\'s. Anyone can ' +
      'say that, and strata has not asked the holder: it does not count as a copy. Whoever opens the address tells its host so.'];
  }
  if (match !== 'exact') return [label, tone, label];
  return [label, tone, label + (proof === 'addressed' ? ' (found by their own name)' : ' (as its holder states)')];
}

export class Stack {
  // networks: NetworkView[] as the API lists them (oldest first).
  // byBytes: the question is about exact bytes, so sightings carry a verdict.
  constructor(networks, {byBytes = false} = {}) {
    this.byBytes = byBytes;
    // The links the user gave for the file on show: a copy at one of them says so, which
    // tells it from the copy a source row found at the same address.
    this.links = new Set();
    this.layers = new Map();
    this.root = el('div', {class: 'strata'});
    const newestFirst = [...networks].reverse();
    newestFirst.forEach((network, i) => {
      const depth = networks.length < 2 ? 0.5 : 1 - i / (networks.length - 1);
      const layer = this.build(network, depth);
      this.layers.set(network.manifest.id, layer);
      this.root.append(layer.root);
    });
  }

  build(network, depth) {
    const m = network.manifest;
    const layer = {
      network,
      chip: el('span', {class: 'chip'}),
      time: el('span', {class: 'muted small'}),
      note: el('p', {class: 'layer-note'}),
      sightings: el('ul', {class: 'sightings'}),
      lines: [],
      trace: el('pre'),
      traceBox: el('details', {class: 'trace', hidden: true}),
      expanded: false,
    };
    layer.more = el('button', {class: 'link more', type: 'button', hidden: true, onclick: () => {
      layer.expanded = true;
      layer.more.hidden = true;
      for (const item of layer.sightings.children) item.hidden = false;
    }});
    append(layer.traceBox, el('summary', {}, 'Show the conversation'), layer.trace);
    layer.root = el('section', {class: 'layer', vars: {'--depth': depth.toFixed(3)}, data: {off: String(network.off)}},
      el('div', {class: 'band', title: m.name + ' appeared in ' + m.born}, m.born),
      el('div', {class: 'layer-body'},
        el('div', {class: 'layer-head'},
          el('h3', {}, el('a', {href: '/networks#' + m.id}, m.name)), layer.chip, layer.time),
        layer.note, layer.sightings, layer.more, layer.traceBox));
    return layer;
  }

  // Adds an entry to a layer, folding away what goes beyond the first few.
  add(layer, item) {
    layer.sightings.append(item);
    const count = layer.sightings.children.length;
    if (!layer.expanded && count > PREVIEW) {
      item.hidden = true;
      layer.more.hidden = false;
      layer.more.textContent = 'Show all ' + count;
    }
  }

  // A layer as it is before anything was asked: what the network is and whether it is on.
  idle(text = null) {
    for (const layer of this.layers.values()) {
      const n = layer.network;
      const label = n.off ? 'off' : !n.ready ? 'needs setup' : 'ready';
      this.set(layer, label, n.off || !n.ready ? '' : 'good', text === null ? (n.ready || n.off ? n.manifest.summary : n.missing) : text);
    }
  }

  set(layer, label, tone, note) {
    layer.chip.textContent = label;
    layer.chip.dataset.tone = tone;
    layer.note.textContent = note || '';
  }

  clear() {
    for (const layer of this.layers.values()) {
      layer.sightings.replaceChildren();
      layer.expanded = false;
      layer.more.hidden = true;
      layer.trace.textContent = '';
      layer.traceBox.hidden = true;
      layer.time.textContent = '';
      layer.root.dataset.outcome = '';
    }
  }

  // Shows one event of a survey.
  event(e) {
    const layer = this.layers.get(e.network);
    if (!layer) return;
    switch (e.kind) {
      case 'state': {
        const [label, tone] = chip(e.state, this.byBytes);
        this.set(layer, label, tone, e.state.message);
        layer.root.dataset.outcome = e.state.outcome;
        if (e.state.outcome !== 'asking' && e.state.outcome !== 'skipped') {
          layer.time.textContent = (e.state.millis / 1000).toFixed(1) + ' s';
        }
        break;
      }
      case 'trace':
        layer.trace.append(e.trace + '\n');
        layer.traceBox.hidden = false;
        break;
      case 'sighting':
        this.add(layer, this.sighting(e.network, e.sighting, e.sighting.match));
        break;
      case 'gone':
        // Of a copy on hearsay the statement is gone: nobody who holds the copy has spoken.
        // A link of the user's that never led to a copy lost none: its holder says no.
        this.add(layer, this.line((e.gone.source_name ? e.gone.source_name + ': ' : '') +
          (e.gone.never ? 'not there' : e.gone.proof === 'hearsay' ? 'no longer said to be there' : 'no longer there'),
          e.gone.locator));
        break;
      case 'source': {
        // A failure without a name is a link's, or a copy's at its own holder: its message
        // says who could not be asked, so no "One source" stands before it.
        const said = e.source.outcome === 'nothing' ? 'does not hold it' : (failures[e.source.reason] || 'failed');
        const unnamed = e.source.outcome !== 'nothing' && e.source.message ? '' : 'One source';
        const who = e.source.source_name || unnamed;
        this.add(layer, this.line(who ? who + ': ' + said : said[0].toUpperCase() + said.slice(1), e.source.message));
        break;
      }
    }
  }

  line(text, detail) {
    return el('li', {class: 'sighting'}, el('div', {class: 'sighting-facts'}, el('span', {}, text),
      detail && el('span', {class: 'locator'}, detail)));
  }

  // One copy. extra is a sentence about its history, shown when the ledger is displayed.
  sighting(network, s, match, extra) {
    const facts = el('div', {class: 'sighting-facts'});
    if (match && matches[match]) {
      const [label, tone, title] = verdict(match, s.proof);
      facts.append(el('span', {class: 'chip', data: {tone}, title}, label));
    }
    const holder = s.holder || s.source_name;
    if (holder) facts.append(el('span', {}, holder));
    if (!s.source && this.links.has(s.locator)) facts.append(el('span', {}, 'your link'));
    if (s.size) facts.append(el('span', {}, (s.size_approx ? 'about ' : '') + bytes(s.size)));
    if (s.copies) facts.append(el('span', {}, plural(s.copies, 'holder')));
    if (day(s.born)) {
      facts.append(el('span', {title: s.born_witnessed ? 'An archive took this copy on that day and recorded the date itself: it is evidence.'
        : s.proof === 'hearsay' ? 'The date given by whoever says the copy is there: a claim, which nobody recorded when it happened.'
        : 'The date its holder gives for the copy: a claim, which nobody recorded when it happened.'},
      'since ' + day(s.born) + ' (' + age(s.born) + (s.born_witnessed ? ', witnessed)' : ')')));
    }
    if (extra) facts.append(el('span', {}, extra));
    const actions = el('span', {class: 'sighting-actions'});
    // Where the locator is a name no program opens, the network may give the address the
    // copy is at today: that is what is opened and copied.
    const address = canOpen(s.address) ? s.address : s.locator;
    if (canOpen(address)) actions.append(external(address, 'Open'));
    actions.append(copyButton(address, 'Copy link'));
    if (s.handoff) {
      actions.append(el('button', {class: 'link', type: 'button', title: s.handoff, onclick: async () => {
        try {
          const doc = await api('/api/networks/' + network + '/handoff', {method: 'POST', body: s});
          save(doc.name, doc.type, doc.data);
        } catch (error) {
          toast(error.message);
        }
      }}, 'Get ' + s.handoff));
    }
    facts.append(actions);
    return el('li', {class: 'sighting', data: {match: match || ''}},
      el('div', {class: 'sighting-title'}, s.title || s.locator), facts,
      s.title ? el('div', {class: 'locator'}, s.locator) : null);
  }

  // Shows what the ledger knows about a file: where each network stands and every copy.
  ledger(detail) {
    this.clear();
    const standings = new Map(detail.standings.map((s) => [s.network, s]));
    // Copies that are on record as there and do not count as the file, by network.
    const weak = new Map();
    for (const copy of detail.copies) {
      if (day(copy.gone_at) || (copy.match !== 'said' && copy.match !== 'name')) continue;
      const n = weak.get(copy.network) || {said: 0, name: 0};
      n[copy.match]++;
      weak.set(copy.network, n);
    }
    for (const [id, layer] of this.layers) {
      const st = standings.get(id);
      const n = layer.network;
      if (!st) {
        this.set(layer, n.off ? 'off' : !n.ready ? 'needs setup' : 'not asked yet', '', n.off || n.ready ? '' : n.missing);
        continue;
      }
      const last = st.attempt;
      let note = last ? 'Last asked ' + age(last.at) + ' ago' : '';
      if (last && last.outcome !== st.evidence && last.message) note += ': ' + last.message;
      if (st.evidence === 'found') this.set(layer, 'remembers it', 'good', 'Found here since ' + day(st.since) + '. ' + note);
      else if (st.evidence === 'nothing') this.set(layer, 'not here', 'bad', 'Not here since ' + day(st.since) + '. ' + note);
      else if (last && last.outcome === 'failed') this.set(layer, failures[last.reason] || 'failed', calm(last.reason) ? '' : 'warn', note);
      else if (weak.get(id)?.said) this.set(layer, weak.get(id).said + ' said to be here', 'warn', note);
      else if (weak.get(id)?.name) this.set(layer, weak.get(id).name + ' by name only', 'warn', note);
      else this.set(layer, 'no copy seen', '', note);
    }
    for (const copy of detail.copies) {
      const layer = this.layers.get(copy.network);
      if (!layer) continue;
      let extra;
      const range = day(copy.first_seen) + (day(copy.last_seen) !== day(copy.first_seen) ? ' to ' + day(copy.last_seen) : '');
      if (!day(copy.first_seen)) extra = 'never seen here: its holder said on ' + day(copy.gone_at) + ' that nothing is there';
      else if (copy.match === 'said' && day(copy.gone_at)) extra = 'this was said ' + range + ', and no longer by ' + day(copy.gone_at);
      else if (copy.match === 'said') extra = 'this was said ' + range;
      else if (day(copy.gone_at)) extra = 'seen ' + day(copy.first_seen) + ', gone by ' + day(copy.gone_at);
      else extra = 'seen ' + range;
      if (copy.sighting.via) extra += ' · found through your link';
      this.add(layer, this.sighting(copy.network, {...copy.sighting, source_name: copy.source_name}, copy.match, extra));
    }
  }
}

