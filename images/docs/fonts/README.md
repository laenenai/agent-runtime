# Local fonts for the docs image

Put `.ttf`/`.otf`/`.ttc` files here (corporate fonts, licensed Microsoft fonts
such as Aptos or Calibri) before `mise run image-docker -- docs` or
`mise run image -- docs`. They are installed into the image and cached.

Font files are git-ignored: they are usually licensed, so they never go into
the repository. Check your licence allows installing them on the sandbox
image (a server).
