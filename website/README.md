# SFMIX Website

Static website for [sfmix.org](https://sfmix.org), built with [Hugo](https://gohugo.io/) and deployed via GitHub Pages.

## CI/CD

Build and deploy: `.github/workflows/website.yml` (repo root). It fetches the looking glass participants and sites data (design doc 016) before building.

DNS is a CNAME from `sfmix.org` to `sfmix.github.io`, managed by the `sfmix_dns` Ansible role in [sfmix/sfmix](https://github.com/sfmix/sfmix).

## Local Development

Requires [Hugo](https://gohugo.io/installation/) (extended edition, v0.142.0+).

```bash
# Fetch participant and site data (the build fails without sites.json)
mkdir -p data
curl -fsSL -o data/participants_table.json https://lg.sfmix.org/api/v1/participants-table
curl -fsSL -o data/sites.json https://lg.sfmix.org/api/v1/sites

# Start dev server with live reload
hugo server

# Visit http://localhost:1313
```

## Content Editing

Pages are Markdown files in `content/`. Each has YAML front matter:

```yaml
---
title: "Page Title"
url: "/page-slug/"
---

Page content in Markdown...
```

