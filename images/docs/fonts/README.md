# Local fonts for the docs image

> **You need a licence that covers this use before you put a font here.**
> Fonts are software under copyright. Microsoft fonts (Calibri, Aptos, Sakkal
> Majalla, Arial, Book Antiqua, …) are licensed for use with Windows or Office
> on a user's device. Installing them in a conversion image that runs on a
> server, renders documents for other people, or is shared with others is a
> different use, and those licences generally do **not** cover it. The same
> applies to commercial corporate fonts.
>
> Only add a font when you hold a licence that covers **server-side use in this
> image** (for example a Monotype/Microsoft server or app-embedding licence, or
> your own corporate font licence that says so), or when the font is under an
> open licence such as the SIL Open Font License. Never take fonts from "free
> font" download sites: those copies are unlicensed and a known malware route.

## How it works

Put `.ttf`/`.otf`/`.ttc` files here, then build the image:
`mise run image-docker -- docs` (or `mise run image -- docs` for Firecracker).
They are installed into the image and take precedence over the substitutes in
`../fonts.conf`.

- Font files are **git-ignored** and never committed.
- An image built with local fonts contains them: do not push it to a shared
  registry or copy it to other machines unless the licence covers that too.
  The build prints which local fonts it includes.
- Without local fonts the image uses free substitutes (Carlito for Calibri,
  Caladea for Cambria, Noto Naskh Arabic for Arabic Windows fonts, P052 for
  Book Antiqua); layouts then differ slightly, most visibly in Arabic text.

Keep a note of which licence covers each font you add (e.g. in your licence
register); the image does not check licences for you.
