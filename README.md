# strata

strata is a program that runs on your own computer and searches many file sharing networks and archives at once. You type what you are looking for once, and strata shows every place where the file can be found, in your browser.

## What it does

- Asks [BitTorrent](https://www.bittorrent.org/beps/bep_0000.html), [eDonkey2000 and Kad](https://www.emule-project.net), [Gnutella](https://rfc-gnutella.sourceforge.net), [Direct Connect](https://adc.sourceforge.io/ADC.html), [IPFS](https://specs.ipfs.tech), Usenet, IRC and FTP (the [IETF RFCs](https://www.rfc-editor.org)), [Gemini](https://geminiprotocol.net), [Nostr](https://github.com/nostr-protocol/nips), [Bluesky](https://bsky.social), [Blossom](https://github.com/hzrd149/blossom), [Hyphanet](https://github.com/hyphanet/fred), the [Internet Archive](https://archive.org) and several web services at the same time, by words or by a file's hashes.
- Computes every name a file goes by on these networks (its "passport": SHA-1, SHA-256, eD2k, Tiger tree hash, BitTorrent infohash, IPFS content id and others) and follows a file to find who holds exactly its bytes.
- Keeps a local list of your files and checks again at a set interval whether the networks still hold them.
- Each network is a plugin. The plugins are built into the program and can also be built as WebAssembly files that run in a sandbox. [`examples/gopher`](examples/gopher) shows how to write a plugin.
- Serves its interface only on `127.0.0.1`. Nothing is shared and nothing is uploaded.

The plugins are independent implementations of the public protocols. To stay compatible, they follow the behaviour of [aMule](https://github.com/amule-project/amule), [eMule](https://www.emule-project.net), [gtk-gnutella](https://github.com/gtk-gnutella/gtk-gnutella), [Transmission](https://github.com/transmission/transmission), libtorrent, mktorrent, the dht library, Verlihub, uhub, ADCH++, Luadch, go-dc, [Kubo](https://github.com/ipfs/kubo), Boxo, [fred](https://github.com/hyphanet/fred), iroffer-dinoex, Wayback and the internetarchive library. No code is copied from any of them.

## Requirements

- Go 1.27 or newer
- GNU Make for the build commands below
- A web browser with JavaScript enabled

## Install

```sh
go install github.com/SaibotiX/strata/cmd/strata@latest
```

Or build from a clone:

```sh
git clone https://github.com/SaibotiX/strata.git
cd strata
make build     # builds bin/strata
make plugins   # builds every network as a WebAssembly plugin in bin/plugins
make check     # runs go vet for the program and for the plugins
```

## Usage

```text
strata                   start strata and open it in your browser
strata serve             start strata without opening a browser
strata search WORDS...   ask every network by words
strata passport FILE     print every name a file goes by
strata locate FILE       follow a file and ask who has exactly its bytes
strata networks          list the networks and whether they are ready
strata link              print an address that opens the running strata in any browser
strata version           print the version
strata help              list the commands
```

Options go before the command: `-dir FOLDER` keeps all data in `FOLDER`, and `-trace` prints each network's conversation for `search` and `locate`.

The folder [`integrations/firefox`](integrations/firefox) holds an add-on for [Firefox](https://github.com/mozilla-firefox/firefox) that searches strata from the address bar (type `@strata`) and from every new tab. Load it through `about:debugging`. `policies.example.json` in the same folder adds strata as a search engine through Firefox's enterprise policies instead.

## Configuration

strata keeps everything in one folder: the `-dir` option, else the `STRATA_DIR` environment variable, else a `strata` folder in your user configuration folder.

- `config.json` is written by the settings page and can be edited by hand:
  - `listen`: the address of the interface, default `127.0.0.1:7872`. Only loopback addresses are accepted.
  - `recheck_days`: how often each of your files is checked again, default `7`; `0` switches this off.
  - `theme`: the name of a CSS file in the `themes` folder inside the data folder; empty uses the built-in look.
  - `networks`: per network, whether it is off, its settings and its sources (trackers, hubs, servers, indexers, relays and so on).
- `secrets.json` holds logins and API keys you enter (for example for a Usenet server, a Newznab or Torznab indexer, or a [Pinata](https://pinata.cloud) account) and is readable only by you.

Default sources, such as the public Veronica-2 server at Floodgap for the Gopher example, can be changed or switched off on the networks page.

## Third-party

| Name | Link | License |
| --- | --- | --- |
| BitTorrent | https://www.bittorrent.org/beps/bep_0000.html | Specification (https://www.bittorrent.org/beps/bep_0000.html); Transmission (https://github.com/transmission/transmission): GPL-2.0-only OR GPL-3.0-only (or any future license endorsed by Mnemosyne LLC, per upstream COPYING) (inspiration, no code copied) |
| Blossom | https://github.com/hzrd149/blossom | Unlicense |
| Bluesky | https://bsky.social | Proprietary (terms: https://bsky.social/about/support/tos) |
| Debian snapshot archive | https://snapshot.debian.org | No license published |
| Direct Connect | https://adc.sourceforge.io/ADC.html | Specification (https://nmdc.sourceforge.io/NMDC.html, https://adc.sourceforge.io/ADC.html) |
| eDonkey2000 and Kad | https://www.emule-project.net | Specification (https://www.emule-project.net); aMule (https://github.com/amule-project/amule): GPL-2.0-or-later, eMule (https://www.emule-project.net): GPL-2.0-or-later (inspirations, no code copied) |
| Firefox | https://github.com/mozilla-firefox/firefox | MPL-2.0 |
| Gemini | https://geminiprotocol.net | Specification (https://geminiprotocol.net) |
| Gnutella | https://rfc-gnutella.sourceforge.net | Specification (https://rfc-gnutella.sourceforge.net); gtk-gnutella (https://github.com/gtk-gnutella/gtk-gnutella): GPL-2.0-or-later (inspiration, no code copied) |
| golang.org/x/net | https://github.com/golang/net | BSD-3-Clause |
| Hyphanet | https://github.com/hyphanet/fred | fred (https://github.com/hyphanet/fred): GPL-2.0-or-later (inspiration, no code copied) |
| IETF RFCs (FTP, IRC, NNTP for Usenet) | https://www.rfc-editor.org | Specification (https://www.rfc-editor.org/rfc-index.html) |
| Internet Archive and Wayback Machine | https://archive.org | Proprietary (terms: https://archive.org/about/terms.php) |
| IPFS | https://specs.ipfs.tech | Specification (https://specs.ipfs.tech); Kubo (https://github.com/ipfs/kubo): MIT OR Apache-2.0 (code before 2019-05-06 MIT only) (inspiration, no code copied); Pinata (https://pinata.cloud): Proprietary (terms: https://pinata.cloud/terms) |
| jsDelivr | https://github.com/jsdelivr/jsdelivr | MIT; service terms: https://www.jsdelivr.com/terms |
| MediaWiki | https://github.com/wikimedia/mediawiki | GPL-2.0-or-later |
| Nostr | https://github.com/nostr-protocol/nips | Specification (https://github.com/nostr-protocol/nips), public domain |
| SearXNG | https://github.com/searxng/searxng | AGPL-3.0-or-later |
| Software Heritage | https://www.softwareheritage.org | Proprietary (terms: https://www.softwareheritage.org/legal/api-terms-of-use/) |
| SQLite | https://sqlite.org | blessing; modernc.org/sqlite (https://gitlab.com/cznic/sqlite), the Go port used: BSD-3-Clause |
| wazero | https://github.com/tetratelabs/wazero | Apache-2.0 |

## AI-generated

Every line of code in this repository, except the third-party components listed above, was generated by AI.

## Disclaimer

This project is not maintained. Issues, pull requests and questions will not be answered, and no updates are planned.
It is provided as is, without warranty of any kind. You use it entirely at your own risk and are solely responsible for how you use it, including compliance with all laws, terms of service and licenses that apply to you. SaibotiX accepts no liability for any damage, loss or legal consequence arising from its use.
Names of third-party projects, products and services are used only to identify them. This project is not affiliated with or endorsed by any of them.

## License

MIT, see [LICENSE](LICENSE). Third-party components keep their own licenses as listed above.
