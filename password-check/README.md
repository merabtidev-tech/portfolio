# Password Check

**Live demo:** https://merabtidev-tech.github.io/portfolio/password-check/

A browser-only tool that estimates how strong a password is and checks whether it has appeared in a known data breach, **without ever sending the password anywhere**.

## The problem

People reuse weak or leaked passwords. Most online "password checkers" ask you to type your password into a site and trust that it isn't stored, which is exactly the habit attackers exploit.

## What I built

- **Strength estimate.** Starts from length × bits per character, then replaces every predictable part with the much smaller number of guesses an attacker needs:
  - common words and passwords (including "l33t" versions like `p@ssw0rd`)
  - keyboard rows and runs (`qwerty`, `azerty`, `1234`, `abcd`, also reversed)
  - repeated characters (`aaaa`) and years (`1998`)
  It then shows the crack time for a fast offline attack (10 billion guesses/s) and a rate-limited online attack (10 guesses/s).
- **Breach check with k-anonymity.**
  1. The password is hashed with SHA-1 in the browser (Web Crypto API).
  2. Only the **first 5 characters** of the hash are sent to the [Have I Been Pwned](https://haveibeenpwned.com/Passwords) range API.
  3. The API returns every leaked hash ending for that prefix (hundreds, padded with fake entries via `Add-Padding`), and the match is done **locally**.
  The page shows exactly what was sent and what stayed on the device.
- **Passphrase generator.** 7 random words from a 256-word list (one random byte = one word, so no bias) + 2 digits + 1 capitalised word ≈ 65 bits, using `crypto.getRandomValues` rather than `Math.random`.

## Security of the page itself

- **Content Security Policy:** scripts only from this site (no inline scripts), and network requests only to `api.pwnedpasswords.com`.
- `referrer: no-referrer`, requests with `credentials: 'omit'`.
- No storage, cookies or analytics, and the field is cleared on `pagehide`.
- The full hash is never displayed: only the 5-character prefix.

## Tech

HTML, CSS, JavaScript (no framework), Web Crypto API, Have I Been Pwned API, CSP.

## What I learned

- How **k-anonymity** lets you query a sensitive dataset without revealing what you're looking for.
- How attackers really guess passwords (dictionaries and patterns first), and why length beats complexity.
- How to lock a page down with a **Content Security Policy**, and why that means moving all JavaScript out of inline `<script>` tags.
- Why `Math.random` isn't suitable for secrets, and how to avoid modulo bias when picking random items.

## Limitations

- The strength score is a heuristic estimate. Libraries like [zxcvbn](https://github.com/dropbox/zxcvbn) use much larger dictionaries.
- SHA-1 is used only because it's the format of the breach dataset, not for storing passwords. Real password storage should use bcrypt, scrypt or Argon2.

## Files

| File | What it does |
|---|---|
| `index.html` | Page structure and the Content Security Policy |
| `style.css` | Styles (same design system as the portfolio) |
| `app.js` | Strength estimate, breach check, passphrase generator, UI |
