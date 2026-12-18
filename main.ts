// Fast log secret redactor: keys, then emails, then cards, in the brief's order.
// Key and email passes are hand-written byte scanners (the email regex backtracks
// badly on long token runs); the card pass keeps the exact regex on a latin1 view,
// which maps bytes 1:1 so non-ASCII bytes pass through untouched.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const L = new Uint8Array(256); // email local-part chars
const D = new Uint8Array(256); // email domain chars
const T = new Uint8Array(256); // letters
const K = new Uint8Array(256); // key body chars
for (let c = 48; c <= 57; c++) { L[c] = 1; D[c] = 1; K[c] = 1; }
for (let c = 65; c <= 90; c++) { L[c] = 1; D[c] = 1; T[c] = 1; K[c] = 1; }
for (let c = 97; c <= 122; c++) { L[c] = 1; D[c] = 1; T[c] = 1; K[c] = 1; }
L[46] = 1; L[95] = 1; L[37] = 1; L[43] = 1; L[45] = 1; // . _ % + -
D[46] = 1; D[45] = 1; // . -
K[95] = 1; K[45] = 1; // _ -
const KEY = Buffer.from('[KEY]');
const EMAIL = Buffer.from('[EMAIL]');

// (sk|pk|mfk)_[A-Za-z0-9_-]{12,}  -- every match contains "k_"
function keyPass(buf) {
  const n = buf.length;
  let last = 0;
  const parts = [];
  let i = buf.indexOf('k_', 0);
  while (i >= 0) {
    let start = -1;
    const p = buf[i - 1];
    if (p === 115 || p === 112) start = i - 1; // sk_ / pk_
    else if (p === 102 && buf[i - 2] === 109) start = i - 2; // mfk_
    if (start >= 0) {
      let end = i + 2;
      while (end < n && K[buf[end]]) end++;
      if (end - i >= 14) { // "k_" + at least 12 body chars
        parts.push(buf.subarray(last, start), KEY);
        last = end;
        i = buf.indexOf('k_', end);
        continue;
      }
    }
    i = buf.indexOf('k_', i + 2);
  }
  if (!parts.length) return buf;
  parts.push(buf.subarray(last));
  return Buffer.concat(parts);
}

// [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}
// Leftmost match: for each '@' in order, the local part is the maximal run of
// local chars ending at it; the domain takes the rightmost dot that still has
// two letters after it (the regex's greedy domain backtracking), then the
// maximal letter run. A failed '@' can start no match, so move to the next.
function emailPass(buf) {
  const n = buf.length;
  let pos = 0;
  let last = 0;
  const parts = [];
  let a = buf.indexOf(64, 0); // '@'
  while (a >= 0) {
    let start = a;
    while (start > pos && L[buf[start - 1]]) start--;
    if (start < a) {
      let runEnd = a + 1;
      while (runEnd < n && D[buf[runEnd]]) runEnd++;
      let end = -1;
      for (let d = runEnd - 1; d >= a + 2; d--) {
        if (buf[d] === 46 && T[buf[d + 1]] && T[buf[d + 2]]) {
          end = d + 3;
          while (end < n && T[buf[end]]) end++;
          break;
        }
      }
      if (end > 0) {
        parts.push(buf.subarray(last, start), EMAIL);
        last = end;
        pos = end;
        a = buf.indexOf(64, pos);
        continue;
      }
    }
    a = buf.indexOf(64, a + 1);
  }
  if (!parts.length) return buf;
  parts.push(buf.subarray(last));
  return Buffer.concat(parts);
}

const inDir = process.env.MAKEFUN_INPUT_DIR ?? '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR ?? '/output';
for (const name of readdirSync(inDir)) {
  if (!name.endsWith('.in')) continue;
  const buf = emailPass(keyPass(readFileSync(inDir + '/' + name)));
  const text = buf.toString('latin1').replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');
  writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', Buffer.from(text, 'latin1'));
}
