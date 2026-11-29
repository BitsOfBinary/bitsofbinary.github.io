# BitsOfBinary

Personal website and technical blog for [BitsOfBinary](https://bitsofbinary.github.io), built with [Astro](https://astro.build), Tailwind CSS, Expressive Code (with custom YARA syntax highlighting), and Pagefind static search, deployed to GitHub Pages via GitHub Actions.

## Structure

- `astro.config.mjs` — Astro configuration, Shiki/Expressive Code YARA grammar, sitemap, and Pagefind integration.
- `src/content.config.ts` — Content collection schema for blog posts and multi-part series.
- `src/content/blog/` — Markdown posts and series folders (e.g. `100-days-of-yara-2023/`).
- `src/assets/images/` — Post images optimized automatically at build time.
- `src/data/series.ts` — Metadata for grouped series cards.
- `src/data/work.ts` — Structured bio, external research, conference talks, and workshops.
- `src/grammars/yara.tmLanguage.json` — TextMate grammar for YARA syntax highlighting.
- `public/` — Static files (`favicon.svg`, `.nojekyll`, and legacy HTML redirects).
- `.github/workflows/deploy.yml` — Automated GitHub Pages build and deploy workflow.

## Adding Content

### Standalone Post

Create `src/content/blog/my-post-slug.md`:

```markdown
---
title: "Post Title"
description: "Concise summary shown in cards and metadata."
pubDate: 2026-12-01
tags: ["YARA", "Malware Analysis"]
---
```

### Multi-Part Series Chapter

1. Add the series metadata entry to `src/data/series.ts`.
2. Add chapter Markdown files under `src/content/blog/<series-id>/01-chapter-slug.md` with:

```markdown
---
title: "Chapter Title"
description: "Chapter summary."
pubDate: 2026-12-01
series: "<series-id>"
part: 1
dayRange: "Part 1"
tags: ["YARA"]
---
```

### Talks & External Research

Add entries to `EXTERNAL_BLOGS`, `CONFERENCE_TALKS`, or `WORKSHOPS` in `src/data/work.ts`.

## Local Development

```powershell
npm install
npm run dev
```

To create and verify the production static build (including Pagefind search index):

```powershell
npm run build
npm run preview
```
