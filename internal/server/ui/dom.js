// Small helpers for building the page. Everything that comes from a network or from the
// user is set as text, never as HTML, so nothing a network says can become markup.

// el('div', {class: 'card', onclick: fn, hidden: true}, child, 'text', [more children])
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key === 'data') Object.assign(node.dataset, value);
    else if (key === 'vars') for (const [name, v] of Object.entries(value)) node.style.setProperty(name, v);
    else if (key in node && key !== 'list' && key !== 'form') node[key] = value;
    else node.setAttribute(key, value === true ? '' : value);
  }
  append(node, children);
  return node;
}

// append(node, child, 'text', [more, children]) adds children; arrays may nest, and
// null, undefined and false are skipped, so a condition can stand where a child would.
export function append(node, ...children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function replace(node, ...children) {
  node.replaceChildren();
  return append(node, children);
}

const units = ['bytes', 'KB', 'MB', 'GB', 'TB', 'PB'];

export function bytes(n) {
  if (!n) return '';
  let i = 0;
  let value = n;
  while (value >= 1000 && i < units.length - 1) { value /= 1000; i++; }
  return (i === 0 ? value : value.toFixed(value < 10 ? 1 : 0)) + ' ' + units[i];
}

export function plural(n, one, many = one + 's') {
  return n + ' ' + (n === 1 ? one : many);
}

const dayFormat = new Intl.DateTimeFormat(undefined, {year: 'numeric', month: 'short', day: 'numeric'});

// A date as a person writes it; '' for a missing one.
export function day(value) {
  if (!value) return '';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) || date.getUTCFullYear() < 1970 ? '' : dayFormat.format(date);
}

// How long ago a moment was, in the largest unit that fits: "3 years", "5 days".
export function age(value, now = Date.now()) {
  if (!value) return '';
  const seconds = Math.max(0, (now - new Date(value).getTime()) / 1000);
  const steps = [[31557600, 'year'], [2629800, 'month'], [86400, 'day'], [3600, 'hour'], [60, 'minute']];
  for (const [size, name] of steps) {
    if (seconds >= size) return plural(Math.floor(seconds / size), name);
  }
  return 'moments';
}

// Links are only made for schemes a browser or another program is meant to open. Anything
// else, such as a javascript: address sent by a hostile network, stays plain text. ed2k: is
// not among them: its links begin "ed2k://|", in which a browser of today reads no address,
// so such a link can only be copied.
const openable = new Set(['http:', 'https:', 'magnet:', 'news:', 'nntp:', 'ftp:', 'gopher:', 'gemini:',
  'ipfs:', 'ipns:', 'irc:', 'ircs:']);

export function canOpen(locator) {
  try {
    return openable.has(new URL(locator).protocol);
  } catch {
    return false;
  }
}

export function external(locator, text) {
  return el('a', {href: locator, target: '_blank', rel: 'noreferrer noopener'}, text);
}

let toastTimer;

// A short message at the bottom of the window.
export function toast(message) {
  document.querySelector('.toast')?.remove();
  clearTimeout(toastTimer);
  const node = el('div', {class: 'toast', role: 'status'}, message);
  document.body.append(node);
  toastTimer = setTimeout(() => node.remove(), 6000);
}

export function copyButton(text, label = 'Copy') {
  return el('button', {class: 'link', type: 'button', onclick: async (event) => {
    try {
      await navigator.clipboard.writeText(text);
      event.target.textContent = 'Copied';
      setTimeout(() => { event.target.textContent = label; }, 1500);
    } catch {
      toast('Copying is not allowed here. Select the text and copy it by hand.');
    }
  }}, label);
}

// Offers bytes to the user as a file to save.
export function save(name, type, base64) {
  const raw = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  const url = URL.createObjectURL(new Blob([raw], {type: type || 'application/octet-stream'}));
  const link = el('a', {href: url, download: name || 'file'});
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}
