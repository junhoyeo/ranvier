// SPDX-License-Identifier: AGPL-3.0-or-later
// Layout and copy audit for docs/deck/deck.html.
// Usage: node tools/audit-deck.cjs deck.html
// Needs Playwright with Google Chrome installed (channel "chrome").
// Reports text or images outside a slide, overlaps with the footer or source line,
// clipped boxes, images that failed to load, fonts that did not load, and copy that
// breaks the deck's writing rules. Exit status is 1 when any issue is found.
const path = require('node:path');
const { chromium } = require('playwright');

const BANNED_CHARS = [
  ['·', 'middle dot'],
  ['—', 'em dash'],
  ['–', 'en dash'],
];
const BANNED_PHRASES = [
  /\bnot only\b/i,
  /\bis where\b/i,
  /\bat the (heart|center)\b/i,
  /\bby design\b/i,
  /\bit's\b|\bwe're\b|\bdon't\b|\bcan't\b|\bisn't\b/i,
];

(async () => {
  const file = process.argv[2];
  if (!file) {
    console.error('usage: node tools/audit-deck.cjs deck.html');
    process.exit(2);
  }
  const browser = await chromium.launch({ channel: 'chrome' });
  const page = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  await page.goto('file://' + path.resolve(file));
  await page.evaluate(() => document.fonts.ready);
  const report = await page.evaluate(({ chars, phrases }) => {
    const out = [];
    const families = ['400 20px "Google Sans"', '500 20px "Google Sans"', '700 20px "Google Sans"', '400 20px "Google Sans Code"', '700 20px "Google Sans Code"'];
    for (const f of families) if (!document.fonts.check(f)) out.push({ p: 0, t: 'font-not-loaded', txt: f });
    const slides = [...document.querySelectorAll('section.slide')];
    slides.forEach((s, i) => {
      const n = i + 1;
      const sr = s.getBoundingClientRect();
      const footer = s.querySelector('.footer');
      const fr = footer ? footer.getBoundingClientRect() : null;
      const source = s.querySelector('.source');
      const srr = source ? source.getBoundingClientRect() : null;
      s.querySelectorAll('*').forEach((e) => {
        if (e.closest('.footer') || e.closest('.source')) return;
        if (e.closest('svg') && e.tagName.toLowerCase() !== 'svg') return;
        const r = e.getBoundingClientRect();
        if (!r.width || !r.height) return;
        const txt = (e.innerText || e.getAttribute('alt') || e.tagName).trim().slice(0, 60);
        if (r.right > sr.right + 1 || r.bottom > sr.bottom + 1 || r.left < sr.left - 1 || r.top < sr.top - 1) out.push({ p: n, t: 'outside', txt });
        const leaf = !e.children.length || ['IMG', 'svg'].includes(e.tagName);
        if (leaf && fr && r.bottom > fr.top - 2 && r.top < fr.bottom) out.push({ p: n, t: 'footer-overlap', txt });
        if (leaf && srr && r.bottom > srr.top + 1 && r.top < srr.bottom) out.push({ p: n, t: 'source-overlap', txt });
      });
      s.querySelectorAll('div, p, td, span, h3, h4, li, dd').forEach((e) => {
        const cs = getComputedStyle(e);
        if ((cs.overflow === 'hidden' || cs.overflowX === 'hidden') && (e.scrollHeight > e.clientHeight + 2 || e.scrollWidth > e.clientWidth + 2) && !e.querySelector('img')) {
          out.push({ p: n, t: 'clipped', txt: (e.innerText || '').slice(0, 60) });
        }
      });
      s.querySelectorAll('img').forEach((img) => {
        if (!img.complete || !img.naturalWidth) out.push({ p: n, t: 'image-not-loaded', txt: img.getAttribute('src') });
      });
      const text = s.innerText;
      for (const [ch, name] of chars) if (text.includes(ch)) out.push({ p: n, t: 'banned-char', txt: name });
      for (const src of phrases) {
        const re = new RegExp(src.source, src.flags);
        const m = text.match(re);
        if (m) out.push({ p: n, t: 'banned-phrase', txt: m[0] });
      }
      const straight = [...s.querySelectorAll('*')].filter((e) => !e.children.length && !e.closest('.mono, .code') && /["']/.test(e.textContent));
      straight.forEach((e) => out.push({ p: n, t: 'straight-quote', txt: e.textContent.trim().slice(0, 60) }));
    });
    return { slides: slides.length, issues: out };
  }, { chars: BANNED_CHARS, phrases: BANNED_PHRASES.map((r) => ({ source: r.source, flags: r.flags })) });
  const seen = new Set();
  for (const r of report.issues) {
    const k = `${r.p}|${r.t}|${r.txt}`;
    if (seen.has(k)) continue;
    seen.add(k);
    console.log(JSON.stringify(r));
  }
  console.log(`SLIDES ${report.slides}`);
  console.log(`ISSUES ${seen.size}`);
  await browser.close();
  process.exit(seen.size ? 1 : 0);
})();
