// The page of a new tab. It stays this extension page on purpose and never forwards to strata:
// Firefox keeps the address bar empty and ready to type in only while the tab shows the new-tab
// address itself. After a forward the bar holds strata's address with the caret in front of it.

// strata's address and the host access for it are written once, in manifest.json.
const manifest = browser.runtime.getManifest();
const strata = new URL(manifest.chrome_settings_overrides.search_provider.search_url).origin;
const access = {origins: manifest.host_permissions};

const here = document.getElementById('here');
const away = document.getElementById('away');
let latest = 0; // counts the looks, so that only the newest one decides
let timer;

document.getElementById('ask').action = strata + '/search';
document.getElementById('start').href = strata + '/';
document.getElementById('address').textContent = new URL(strata).host;

// Reports whether strata is known to be away. The one thing ever requested is strata's search
// description, which is public and needs no token. When the user has switched the host access
// off, Firefox refuses that request and nothing can be known: the search box stays.
async function isAway() {
  if (!await browser.permissions.contains(access)) return false;
  try {
    return !(await fetch(strata + '/opensearch.xml', {cache: 'no-store'})).ok;
  } catch {
    return true;
  }
}

// Shows the search box or the hint. While strata is away it looks again every two seconds, so
// the search box comes back by itself once strata runs.
async function look() {
  const mine = ++latest;
  clearTimeout(timer);
  const gone = await isAway();
  if (mine !== latest) return;
  here.hidden = gone;
  away.hidden = !gone;
  if (gone) timer = setTimeout(wake, 2000);
}

// A tab that is not in view asks nothing; it looks when it comes into view.
function wake() {
  if (!document.hidden) look();
}

document.addEventListener('visibilitychange', wake);
wake();
