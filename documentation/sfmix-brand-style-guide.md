# SFMIX Brand & Style Guide

Reference for maintaining visual and verbal consistency across SFMIX web properties, tools, and generated materials.

---

## Identity

- **Full name**: San Francisco Metropolitan Internet eXchange
- **Abbreviation**: SFMIX (all caps, no periods)
- **Tagline**: *Local, sustainable, organic … bits.*
- **Domain**: sfmix.org
- **ASNs**: AS 12276 (SFMIX infrastructure), AS 63055 (route servers), AS 40271 (SFMIX Transit)
- **PeeringDB**:
  - [net/8123](https://www.peeringdb.com/net/8123) (AS 12276)
  - [net/12016](https://www.peeringdb.com/net/12016) (AS 63055)
  - [net/37534](https://www.peeringdb.com/net/37534) (AS 40271, SFMIX Transit)

When referring to the organization in running text, use "SFMIX" on first and subsequent references. The full name should appear in page titles, legal/copyright lines, and metadata.

---

## Logo

The primary logo is an origami / folded-paper wordmark spelling **SFMIX**. Each letter is a distinct color that together form a rainbow spectrum left-to-right:

| Letter | Primary Color | Approximate Hex                    |
|--------|---------------|------------------------------------|
| S      | Purple        | `#8B2FC9` / `#C084E8` (light face) |
| F      | Blue          | `#3B7DD8` / `#89B4F8` (light face) |
| M      | Green-Yellow  | `#A0C814` / `#C8E03C` (light face) |
| I      | Yellow-Orange | `#E8B000` / `#F0D040` (light face) |
| X      | Red-Orange    | `#D42020` / `#E85830` (light face) |

### Logo files

| Asset                      | Path                                      | Usage                        |
|----------------------------|-------------------------------------------|------------------------------|
| Full wordmark (large, PNG) | `website/static/img/sfmix-logo-large.png` | Hero sections, presentations |
| Favicon 32×32              | `website/static/img/favicon-32x32.png`    | Browser tab                  |
| Favicon 192×192            | `website/static/img/favicon-192x192.png`  | Android home screen          |
| Apple touch icon           | `website/static/img/apple-touch-icon.png` | iOS home screen              |

### Logo usage rules

- Always display on a dark or transparent background; the folded-paper style has no built-in background.
- Maintain clear space equal to at least the height of the "I" on all sides.
- Do not rotate, skew, recolor, or add effects (outlines, glows) to the logo.
- On dark backgrounds, apply a subtle `drop-shadow(0 2px 8px rgba(0,0,0,0.4))` for legibility if needed.

---

## Color Palette

Colors (light and dark schemes), fonts and layout tokens are the CSS custom properties in `website/static/css/style.css`.

### Logo rainbow (decorative)

The logo's rainbow spectrum (purple → blue → green → yellow → orange → red) may be used as a decorative gradient in banners, loading animations, or accent stripes. Reference implementation: the snappy speed-test landing page uses a rainbow gradient inspired by fiber-optic light.

---

## Imagery & Media

### Hero

- **Desktop**: Looping background video (`video/hero-bg.mp4`), dark overlay at `rgba(0,0,0,0.45)`
- **Mobile**: Static image fallback (Sutro Tower by Marc Liyanage, CC BY-SA 2.0)
- Inner pages use gradient or video page headers with the same overlay treatment

### Photography style

- San Francisco landmarks and skyline (Golden Gate Bridge, Sutro Tower, Bay Bridge at night)
- Data center / fiber optic imagery (fiber cables, network racks, fiber light)
- Tone: professional but approachable; not overly corporate

### Social sharing image

`sfmix-fiber-spray.png` — used for OpenGraph / Twitter Card metadata on ancillary services.

---

## Voice & Tone

- **Professional but approachable** — SFMIX is community-operated, not a large corporation.
- **Technical audience** — Assume readers understand networking concepts (BGP, peering, ASN). No need to over-explain.
- **Concise** — Prefer short, direct sentences. Avoid marketing fluff.
- **Tagline spirit** — "Local, sustainable, organic … bits." reflects a sense of humor and locality. Maintain that personality where appropriate, especially on landing pages and About content.

---

## Sub-brands & Services

| Service            | URL               | Notes                                   |
|--------------------|-------------------|-----------------------------------------|
| Main website       | sfmix.org         | Hugo static site                        |
| Participant portal | portal.sfmix.org  | Django + Tailwind                       |
| SSO / Login        | login.sfmix.org   | Authentik                               |
| Monitoring         | grafana.sfmix.org | Grafana (OIDC via Authentik)            |
| Looking Glass      | lg.sfmix.org      | Rust binary (telnet/SSH/MCP)            |
| Speed Test         | snappy.sfmix.org  | Multi-tool speed test with landing page |

All sub-services should use the SFMIX favicon and reference the primary color palette. Navigation back to sfmix.org should be available.

---

## File & Asset Locations

```
website/static/css/style.css          — canonical CSS with all custom properties
website/static/img/sfmix-logo-large.png — primary logo
website/static/img/favicon-*.png      — favicons
website/static/img/hero-mobile-*.jpg  — mobile hero fallback images
website/layouts/_default/baseof.html  — HTML boilerplate & meta tags
portal/templates/base.html            — portal base template (Tailwind)
```
