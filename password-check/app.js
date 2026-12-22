/* =========================================================================
   PASSWORD CHECK — by Yasser Merabti
   Everything runs in the browser. The password is never stored or sent.
   Only the first 5 characters of its SHA-1 hash go to the breach API.
   ========================================================================= */
'use strict';

(() => {
  /* =======================================================================
     DATA
     ======================================================================= */

  // Most common passwords (rough popularity order). An exact match = very weak.
  const COMMON_PASSWORDS = [
    '123456', 'password', '123456789', '12345678', '12345', 'qwerty', '1234567', '111111', '123123', 'abc123',
    '1234567890', 'password1', 'iloveyou', '000000', 'qwerty123', '1q2w3e4r', 'admin', 'qwertyuiop', '654321', '555555',
    'lovely', '7777777', 'welcome', '888888', 'princess', 'dragon', 'password123', '123qwe', '666666', '1qaz2wsx',
    'monkey', 'letmein', 'football', 'sunshine', 'master', 'shadow', 'baseball', 'superman', 'trustno1', 'azerty',
    'michael', 'charlie', 'starwars', 'freedom', 'whatever', 'hello', 'passw0rd', 'login', 'access', 'flower',
    'secret', 'computer', 'internet', 'soccer', 'batman', 'summer', 'jordan', 'liverpool', 'mustang', 'ninja',
    'cheese', 'hunter', 'killer', 'pokemon', 'naruto', 'bonjour', 'soleil', 'algerie'
  ];

  // Words people often build passwords from. Found inside a password = predictable.
  const WORDS = [
    ...COMMON_PASSWORDS.filter((w) => /^[a-z]{4,}$/.test(w)),
    'pass', 'love', 'user', 'root', 'test', 'guest', 'winter', 'spring', 'autumn', 'monday', 'friday',
    'january', 'june', 'july', 'march', 'april', 'august', 'october', 'december', 'qwer', 'asdf', 'zxcv',
    'google', 'facebook', 'instagram', 'apple', 'samsung', 'windows', 'linux', 'android', 'iphone',
    'school', 'student', 'university', 'algeria', 'alger', 'bechar', 'oran', 'paris', 'france', 'london',
    'yasser', 'mohamed', 'ahmed', 'amine', 'sara', 'money', 'family', 'house', 'happy', 'pizza', 'coffee',
    'chocolate', 'orange', 'banana', 'tiger', 'lion', 'eagle', 'angel', 'star', 'blue', 'green', 'black', 'white'
  ];
  const WORDS_SORTED = [...new Set(WORDS)].sort((a, b) => b.length - a.length); // longest first

  // Keyboard rows and runs people slide along ("qwe", "1234", "abcd"), plus AZERTY for French keyboards.
  const SEQUENCES = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'azertyuiop', 'qsdfghjklm', 'wxcvbn', '1234567890', 'abcdefghijklmnopqrstuvwxyz'];
  const SEQ_BOTH_WAYS = [...SEQUENCES, ...SEQUENCES.map((s) => [...s].reverse().join(''))];

  // "L33t" swaps attackers undo automatically: p@ssw0rd -> password
  const LEET = { '@': 'a', '4': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', '$': 's', '5': 's', '7': 't', '+': 't' };

  // 256 short words for passphrases: one random byte picks one word (exactly 8 bits each).
  const PASSPHRASE_WORDS = [
    'able', 'acid', 'aged', 'also', 'area', 'army', 'away', 'baby', 'back', 'ball', 'band', 'bank', 'base', 'bath', 'bear', 'beat',
    'bell', 'belt', 'best', 'bird', 'blow', 'blue', 'boat', 'body', 'bone', 'book', 'boot', 'born', 'boss', 'both', 'bowl', 'bulk',
    'burn', 'bush', 'busy', 'cafe', 'cake', 'call', 'calm', 'camp', 'card', 'care', 'cart', 'case', 'cash', 'cast', 'cell', 'chat',
    'chip', 'city', 'clay', 'club', 'coal', 'coat', 'code', 'cold', 'cook', 'cool', 'copy', 'corn', 'cost', 'crew', 'crop', 'dark',
    'data', 'date', 'dawn', 'deal', 'deep', 'deer', 'desk', 'dial', 'dish', 'dock', 'door', 'dove', 'draw', 'drop', 'drum', 'duck',
    'dust', 'duty', 'earn', 'east', 'easy', 'edge', 'else', 'even', 'ever', 'exam', 'face', 'fact', 'fair', 'fall', 'farm', 'fast',
    'fear', 'feed', 'feel', 'file', 'film', 'find', 'fine', 'fire', 'firm', 'fish', 'five', 'flag', 'flat', 'flow', 'folk', 'food',
    'foot', 'fork', 'form', 'fort', 'four', 'free', 'frog', 'fuel', 'full', 'fund', 'gain', 'game', 'gate', 'gear', 'gift', 'girl',
    'glad', 'glow', 'goal', 'gold', 'golf', 'good', 'grab', 'gray', 'grid', 'grow', 'gulf', 'hair', 'half', 'hall', 'hand', 'hang',
    'harm', 'hawk', 'head', 'heat', 'help', 'herb', 'hero', 'high', 'hill', 'hint', 'hold', 'hole', 'home', 'hook', 'hope', 'horn',
    'host', 'hour', 'huge', 'hunt', 'idea', 'inch', 'iron', 'item', 'jazz', 'join', 'joke', 'jump', 'jury', 'keen', 'keep', 'kick',
    'kind', 'king', 'kite', 'knee', 'lake', 'lamp', 'land', 'lane', 'last', 'late', 'lawn', 'lead', 'leaf', 'lean', 'left', 'lens',
    'life', 'lift', 'lime', 'line', 'link', 'lion', 'list', 'load', 'loan', 'lock', 'loft', 'long', 'loop', 'lord', 'loud', 'love',
    'luck', 'lung', 'mail', 'main', 'make', 'mall', 'many', 'map', 'mark', 'mask', 'mass', 'mate', 'meal', 'meat', 'menu', 'mild',
    'milk', 'mill', 'mind', 'mint', 'mist', 'mode', 'moon', 'more', 'moss', 'most', 'move', 'much', 'mule', 'must', 'nail', 'name',
    'navy', 'near', 'neat', 'neck', 'nest', 'news', 'next', 'nice', 'nine', 'node', 'noon', 'nose', 'note', 'oak', 'open', 'oven'
  ];
  const PASSPHRASE_LENGTH = 7; // 7 words x 8 bits + 2 digits (~6.6 bits) + 1 capitalised word (~2.8 bits) ≈ 65 bits

  /* =======================================================================
     STRENGTH ESTIMATE
     Start from "length x bits per character", then replace every predictable
     part (common word, keyboard run, repeated character, year) with the much
     smaller number of guesses an attacker needs for it.
     ======================================================================= */
  function charPool(p) {
    let n = 0;
    if (/[a-z]/.test(p)) n += 26;
    if (/[A-Z]/.test(p)) n += 26;
    if (/[0-9]/.test(p)) n += 10;
    if (/[^A-Za-z0-9]/.test(p)) n += 33; // symbols, spaces and other characters
    return Math.max(n, 10);
  }

  function analyze(p) {
    const chars = [...p];
    const len = chars.length;
    if (!len) return null;

    const pool = charPool(p);
    const perChar = Math.log2(pool);
    const lowerChars = chars.map((c) => c.toLowerCase());
    const lower = lowerChars.join('');
    const normalized = lowerChars.map((c) => LEET[c] || c).join('');
    const found = [];

    // Exact match with a very common password: attackers try these first.
    const rank = Math.max(COMMON_PASSWORDS.indexOf(lower), COMMON_PASSWORDS.indexOf(normalized));
    if (rank >= 0) {
      return { len, pool, bits: Math.log2(rank + 2), found: ['one of the most common passwords'], common: true };
    }

    let bits = len * perChar;
    const used = new Array(len).fill(false);
    const replace = (start, length, patternBits, label) => {
      for (let i = start; i < start + length; i++) if (used[i]) return;
      for (let i = start; i < start + length; i++) used[i] = true;
      bits += patternBits - length * perChar;
      found.push(label);
    };

    // 1) Dictionary words (also catches l33t versions like "p@ss")
    for (const w of WORDS_SORTED) {
      let at = normalized.indexOf(w);
      while (at !== -1) {
        replace(at, w.length, 11, `word "${chars.slice(at, at + w.length).join('')}"`);
        at = normalized.indexOf(w, at + 1);
      }
    }

    // 2) Keyboard rows and alphabet / number runs of 3+ characters
    for (let i = 0; i < len - 2; i++) {
      let best = 0;
      for (const seq of SEQ_BOTH_WAYS) {
        let j = i + 3;
        while (j <= len && seq.includes(lower.slice(i, j))) j++;
        best = Math.max(best, j - 1 - i);
      }
      if (best >= 3) {
        replace(i, best, 4 + Math.log2(best), `pattern "${chars.slice(i, i + best).join('')}"`);
        i += best - 1;
      }
    }

    // 3) Repeated characters: "aaaa", "1111"
    for (let i = 0; i < len; ) {
      let j = i + 1;
      while (j < len && lowerChars[j] === lowerChars[i]) j++;
      if (j - i >= 3) replace(i, j - i, perChar + Math.log2(j - i), `repeat "${chars.slice(i, j).join('')}"`);
      i = j;
    }

    // 4) Years: 1950–2039 are guessed early
    const yearRe = /(19[5-9]\d|20[0-3]\d)/g;
    let m;
    while ((m = yearRe.exec(lower)) !== null) replace(m.index, 4, 7, `year "${m[0]}"`);

    return { len, pool, bits: Math.max(bits, 0), found, common: false };
  }

  function scoreOf(bits) {
    if (bits < 28) return 0;
    if (bits < 36) return 1;
    if (bits < 60) return 2;
    if (bits < 80) return 3;
    return 4;
  }

  const LABELS = [
    ['Very weak', 'Guessed almost instantly.'],
    ['Weak', 'Would fall quickly to a determined attacker.'],
    ['Fair', 'OK for low-value accounts. Longer is better.'],
    ['Strong', 'Hard to crack. Use it only on one site.'],
    ['Very strong', 'Excellent. Keep it in a password manager.']
  ];

  // Average guesses = half the search space. Shown as a human duration.
  function crackTime(bits, guessesPerSecond) {
    const seconds = Math.pow(2, Math.max(bits - 1, 0)) / guessesPerSecond;
    const units = [
      ['second', 1], ['minute', 60], ['hour', 3600], ['day', 86400],
      ['month', 2629800], ['year', 31557600], ['century', 3155760000]
    ];
    if (seconds < 1) return 'Instantly';
    if (seconds >= 100 * 3155760000) return 'Centuries+';
    let unit = units[0];
    for (const u of units) if (seconds >= u[1]) unit = u;
    const n = Math.round(seconds / unit[1]);
    const name = unit[0] === 'century' ? (n === 1 ? 'century' : 'centuries') : unit[0] + (n === 1 ? '' : 's');
    return `${n.toLocaleString()} ${name}`;
  }

  /* =======================================================================
     BREACH CHECK (k-anonymity)
     ======================================================================= */
  async function sha1Hex(text) {
    const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  }

  async function fetchRange(prefix) {
    const url = `https://api.pwnedpasswords.com/range/${prefix}`;
    const base = { cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' };
    try {
      // "Add-Padding" asks the API to add fake entries so the response size reveals nothing.
      const res = await fetch(url, { ...base, headers: { 'Add-Padding': 'true' } });
      if (res.ok) return res.text();
    } catch (e) { /* fall through and retry without padding */ }
    const res = await fetch(url, base);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  }

  /* =======================================================================
     PASSPHRASE GENERATOR (crypto.getRandomValues — not Math.random)
     ======================================================================= */
  function randomByte() { return crypto.getRandomValues(new Uint8Array(1))[0]; }
  function randomBelow(n) { // unbiased: reject values that would skew the result
    const limit = 256 - (256 % n);
    let b;
    do { b = randomByte(); } while (b >= limit);
    return b % n;
  }
  function generatePassphrase() {
    const words = Array.from(crypto.getRandomValues(new Uint8Array(PASSPHRASE_LENGTH)), (b) => PASSPHRASE_WORDS[b]);
    const cap = randomBelow(PASSPHRASE_LENGTH);
    words[cap] = words[cap][0].toUpperCase() + words[cap].slice(1);
    const digits = String(randomBelow(100)).padStart(2, '0');
    const bits = PASSPHRASE_LENGTH * 8 + Math.log2(100) + Math.log2(PASSPHRASE_LENGTH);
    return { value: `${words.join('-')}-${digits}`, bits };
  }

  /* =======================================================================
     UI
     ======================================================================= */
  const $ = (s) => document.querySelector(s);
  const tool = $('.tool');
  const input = $('#pw');
  const toggle = $('#toggle');
  const verdict = $('#verdict');
  const checkBtn = $('#check');
  const genBtn = $('#generate');
  const breachBox = $('#breach');
  const patternsEl = $('#patterns');
  const checkEls = Object.fromEntries([...document.querySelectorAll('[data-check]')].map((li) => [li.dataset.check, li]));
  const tOffline = $('#t-offline'), tOnline = $('#t-online'), tBits = $('#t-bits');
  const sHash = $('#s-hash'), sSent = $('#s-sent'), sKept = $('#s-kept');

  let generatedBits = null; // known true entropy when the value came from the generator
  let hashRun = 0;

  function setCheck(name, state, extra = '') {
    const li = checkEls[name];
    li.classList.remove('ok', 'fail', 'pending');
    if (state) li.classList.add(state);
    const note = li.querySelector('.mono');
    if (note) note.textContent = extra;
  }

  function resetBreach() {
    tool.removeAttribute('data-breached');
    breachBox.hidden = true;
    breachBox.className = 'breach';
    setCheck('breach', 'pending', '(not checked yet)');
    sSent.textContent = 'Sent: nothing yet';
  }

  async function showHashPreview(value) {
    const run = ++hashRun;
    if (!value || !window.crypto || !crypto.subtle) { sHash.textContent = 'Hash: —'; sKept.textContent = 'Kept on your device: —'; return; }
    const hash = await sha1Hex(value);
    if (run !== hashRun) return; // a newer keystroke already started
    // Show only the prefix; mask the rest so the screen never shows the full hash.
    sHash.textContent = `Hash: ${hash.slice(0, 5)}${'•'.repeat(35)}`;
    sKept.textContent = 'Kept on your device: the other 35 characters (never sent)';
  }

  function render() {
    const value = input.value;
    resetBreach();
    checkBtn.disabled = !value;
    showHashPreview(value);

    if (!value) {
      tool.removeAttribute('data-score');
      verdict.textContent = 'Start typing to see an estimate.';
      [tOffline, tOnline, tBits].forEach((el) => { el.textContent = '—'; });
      ['length', 'case', 'digit', 'symbol', 'patterns'].forEach((c) => setCheck(c, null));
      patternsEl.hidden = true;
      return;
    }

    const a = analyze(value);
    const bits = generatedBits ?? a.bits;
    const score = a.common ? 0 : scoreOf(bits);
    tool.dataset.score = String(score);

    const [label, sub] = LABELS[score];
    const subText = a.common ? 'This is one of the most common passwords in the world.'
      : generatedBits ? `Generated: ${PASSPHRASE_LENGTH} random words + 2 digits ≈ ${Math.round(bits)} bits of true randomness.`
      : sub;
    verdict.innerHTML = '';
    verdict.append(label);
    const small = document.createElement('small');
    small.textContent = subText;
    verdict.append(small);

    tOffline.textContent = crackTime(bits, 1e10);
    tOnline.textContent = crackTime(bits, 10);
    tBits.textContent = String(Math.round(bits));

    setCheck('length', a.len >= 12 ? 'ok' : 'fail');
    setCheck('case', /[a-z]/.test(value) && /[A-Z]/.test(value) ? 'ok' : 'fail');
    setCheck('digit', /\d/.test(value) ? 'ok' : 'fail');
    setCheck('symbol', /[^A-Za-z0-9]/.test(value) ? 'ok' : 'fail');
    const patternsOk = !a.found.length || generatedBits !== null;
    setCheck('patterns', patternsOk ? 'ok' : 'fail');
    patternsEl.hidden = patternsOk;
    if (!patternsOk) patternsEl.textContent = `Predictable parts: ${a.found.join(', ')}`;
  }

  async function checkBreach() {
    const value = input.value;
    if (!value) return;
    if (!window.crypto || !crypto.subtle) {
      showBreach('is-error', 'Can’t check here', 'Breach checks need a secure (HTTPS) page.');
      return;
    }
    checkBtn.disabled = true;
    checkBtn.textContent = 'Checking…';
    try {
      const hash = await sha1Hex(value);
      const prefix = hash.slice(0, 5);
      const suffix = hash.slice(5);
      sSent.textContent = `Sent: ${prefix} (5 characters only)`;
      const body = await fetchRange(prefix);
      if (input.value !== value) return; // the password changed while we waited

      let count = 0, realMatches = 0;
      for (const line of body.split('\n')) {
        const [suf, c] = line.trim().split(':');
        const n = parseInt(c, 10) || 0;
        if (n > 0) realMatches++;           // padding entries have a count of 0
        if (suf === suffix && n > 0) count = n;
      }

      if (count > 0) {
        tool.dataset.breached = 'true';
        setCheck('breach', 'fail', `(seen ${count.toLocaleString()} times)`);
        showBreach('is-found', 'Leaked — don’t use it',
          `This password appeared ${count.toLocaleString()} times in known data breaches. Attackers try leaked passwords first, so it’s unsafe even if it looks strong.`);
        verdict.innerHTML = '';
        verdict.append('Leaked');
        const small = document.createElement('small');
        small.textContent = 'Found in real data breaches. Pick a different one.';
        verdict.append(small);
      } else {
        setCheck('breach', 'ok', '(checked)');
        showBreach('is-safe', 'Not found in breaches',
          `Compared against ${realMatches.toLocaleString()} leaked hashes sharing the prefix ${prefix}. Not being leaked doesn’t make it strong, so check the score above too.`);
      }
    } catch (err) {
      showBreach('is-error', 'Couldn’t reach the breach service', 'Check your connection and try again. Your password was not sent anywhere.');
    } finally {
      checkBtn.textContent = 'Check data breaches';
      checkBtn.disabled = !input.value;
    }
  }

  function showBreach(cls, title, text) {
    breachBox.className = `breach ${cls}`;
    breachBox.innerHTML = '';
    const strong = document.createElement('strong');
    strong.textContent = title;
    breachBox.append(strong, document.createTextNode(text));
    breachBox.hidden = false;
  }

  /* ---- Events ---- */
  input.addEventListener('input', () => { generatedBits = null; render(); });
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') checkBreach(); });
  checkBtn.addEventListener('click', checkBreach);

  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });

  genBtn.addEventListener('click', () => {
    const p = generatePassphrase();
    input.value = p.value;
    input.type = 'text';
    toggle.setAttribute('aria-pressed', 'true');
    toggle.setAttribute('aria-label', 'Hide password');
    generatedBits = p.bits;
    render();
    input.focus();
  });

  // Never leave a typed password behind in the page (e.g. back/forward cache).
  window.addEventListener('pagehide', () => { input.value = ''; });

  render();
})();
