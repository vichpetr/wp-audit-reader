# Content scan

`content-scan` reads posts, excerpts, comments, widgets, theme settings (`widget_*`, `theme_mods_*`) and custom fields as untrusted text. Nothing is rendered, parsed into a DOM or executed.

| Rule | Severity | Meaning |
|------|----------|---------|
| `hidden-content` | critical | Element hidden by CSS (display:none, visibility:hidden, zero size, off screen) containing a foreign link or embed |
| `foreign-script` | critical | Script loaded from a foreign domain |
| `meta-refresh` | critical | Meta refresh to a foreign domain |
| `foreign-frame` | warn | iframe, object or embed from a foreign domain |
| `inline-script` | warn | Script without `src` inside content |
| `spam-link` | warn | Foreign link whose address or text contains a spam word |
| `link-farm` | warn | Five or more links to one foreign domain in one item |
| `foreign-language` | warn | Mostly Cyrillic, CJK, Arabic or Thai text on a Latin-language site |
| `foreign-link` | info | Any other foreign link; listed in `data` only, never as a finding |

A domain is foreign unless it is the site itself (including subdomains), on the built-in allowlist or in the `allowed_domains` setting. Subdomains of allowed domains are allowed; lookalikes such as `facebook.com.evil.example` are not.

Built-in allowlist: facebook.com, fb.com, instagram.com, youtube.com, youtu.be, youtube-nocookie.com, google.com, google.cz, googleapis.com, gstatic.com, googletagmanager.com, wordpress.org, wordpress.com, w.org, gravatar.com, twitter.com, x.com, linkedin.com, vimeo.com, mapy.cz, seznam.cz, wikipedia.org, gov.cz, schema.org, w3.org, creativecommons.org, github.com.

Built-in spam words: casino, kasino, sázk, sazk, poker, betting, gambl, slots, viagra, cialis, pharma, farma, porn, escort. Add more with the `suspicious_words` setting.

Output evidence is at most 160 characters of context around the match. The scan runs in batches (posts, comments, options, postmeta); call again with `next_cursor` while `truncated` is true.
