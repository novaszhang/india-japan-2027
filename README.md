# Trip site

A password-protected static page, served by GitHub Pages.

- `src/index.html`: the readable page. Edit this one. It is git-ignored and never pushed.
- `index.html`: the encrypted page that gets published. Don't edit it by hand.

After editing `src/index.html`, rebuild and push:

```bash
node build.js
git add index.html && git commit -m "Update trip" && git push
```

To get the readable page back from the published one (new computer, lost `src/`):

```bash
node decrypt.js
```

Both scripts ask for the password, or read it from `SITE_PASSWORD`. Needs Node 18+.
