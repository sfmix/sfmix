# Vendored third-party assets

The portal serves every third-party script and stylesheet itself, from these
committed copies, through collectstatic and WhiteNoise at image build. Nothing
is hotlinked from a CDN: the portal keeps working when upstream is offline, and
no third party sees which operator pages are open (doc 020's route pages
require it). Pin an exact version; never a range.

| File | Package | Version | Licence | Source |
|---|---|---|---|---|
| `js/vendor/alpine.min.js` | Alpine.js | 3.17.6 | MIT | `https://cdn.jsdelivr.net/npm/alpinejs@3.17.6/dist/cdn.min.js` |
| `js/vendor/uPlot.iife.min.js`, `css/vendor/uPlot.min.css` | uPlot | 1.6.31 | MIT | `https://github.com/leeoniya/uPlot` (dist/) |
| `js/vendor/maplibre-gl.js`, `css/vendor/maplibre-gl.css` | MapLibre GL JS | 5.24.0 | BSD-3-Clause | `https://unpkg.com/maplibre-gl@5.24.0/dist/` (same copy as `website/static/vendor/maplibre-gl/`) |
| `wrapped/static/wrapped/2026/Shrikhand-Regular.ttf` | Shrikhand | 1.001 | OFL-1.1 (`OFL.txt` beside it) | `https://github.com/google/fonts/tree/main/ofl/shrikhand` |
| `wrapped/static/wrapped/2026/horse.json` | Muybridge, *The Horse in Motion*, 1878, reduced to a grid of lights | n/a | Public domain | `https://commons.wikimedia.org/wiki/File:Muybridge_race_horse_animated.gif` |

To upgrade: download the exact version, keep the one-line header naming it,
delete any trailing `sourceMappingURL` line (collectstatic's manifest step fails
on a map file we don't ship),
update this table, and check the pages that use it (Alpine: every page's nav;
uPlot: traffic charts; MapLibre: the circuit route map).
