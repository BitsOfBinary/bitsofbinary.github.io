# BitsOfBinary

Personal website and blog for [BitsOfBinary](https://bitsofbinary.github.io), built with Jekyll (`minima` theme) and hosted on GitHub Pages.

## Structure

- `_config.yml` — Site metadata, theme, plugins, and build exclusions.
- `index.md` — Home page (`home` layout listing posts).
- `about.md` — About page (`/about/`), talks, blogs, and workshops.
- `_posts/` — Blog posts in `YYYY-MM-DD-slug.md` format.
- `assets/images/` — Images grouped by post or topic (e.g. `assets/images/100daysofyara/`).

## Adding a New Post

1. Create `_posts/YYYY-MM-DD-your-post-slug.md` with front matter:

   ```markdown
   ---
   layout: post
   title: "Your Post Title"
   date: YYYY-MM-DD HH:MM:SS -0000
   categories: yara
   ---
   ```

2. Place any images in `assets/images/your-post-slug/` and reference them with `/assets/images/your-post-slug/image.png`.

## Local Preview

Requires Ruby and Bundler:

```bash
bundle install
bundle exec jekyll serve
```
