const TRACKING_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'utm_id',
  'fbclid',
  'gclid',
  'dclid',
  'msclkid',
  'mc_cid',
  'mc_eid',
  'yclid',
  '_hsenc',
  '_hsmi',
  'igshid',
]);

/**
 * Deterministic BPE-aligned LLM token estimator (cl100k_base / o200k_base calibrated).
 * Counts CJK characters, words/subwords, numbers, code symbols, and whitespace transitions.
 */
export function estimateTokens(text) {
  if (!text || typeof text !== 'string') return 0;
  let tokens = 0;

  // Match CJK ideographs individually (~1 token each), alphanumeric runs (~4 chars/token),
  // punctuation/operator clusters, and newlines.
  const re =
    /[\u3000-\u9fff\uac00-\ud7af\uf900-\ufaff]|[A-Za-z]+|\d+|[^\sA-Za-z0-9\u3000-\u9fff\uac00-\ud7af]+|\n/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const tok = m[0];
    const cp = tok.codePointAt(0);
    if (
      (cp >= 0x3000 && cp <= 0x9fff) ||
      (cp >= 0xac00 && cp <= 0xd7af) ||
      (cp >= 0xf900 && cp <= 0xfaff)
    ) {
      tokens += 1;
    } else if (/^[A-Za-z]+$/.test(tok)) {
      tokens += tok.length <= 6 ? 1 : Math.ceil(tok.length / 4.2);
    } else if (/^\d+$/.test(tok)) {
      tokens += Math.ceil(tok.length / 3);
    } else if (tok === '\n') {
      tokens += 0.5;
    } else {
      tokens += Math.ceil(tok.length / 2);
    }
  }
  return Math.max(1, Math.round(tokens));
}

function slugifyHeading(heading) {
  return String(heading || '')
    .toLowerCase()
    .replace(/^#+\s*/, '')
    .replace(/[`*_~[\]()]/g, '')
    .replace(/[^a-z0-9\u4e00-\u9fff]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
}

function classifyMarkdownBlock(blockText) {
  if (/^#{1,6}\s+/.test(blockText)) return 'heading';
  if (/^(?:```|~~~)/.test(blockText)) return 'code';
  if (/^\|.+\|\n\|[\s:|-]+\|/m.test(blockText)) return 'table';
  if (/^>\s?/.test(blockText)) return 'blockquote';
  if (/^(?:[-*+]\s+|\d+\.\s+)/.test(blockText)) return 'list';
  if (/^---+$/.test(blockText)) return 'separator';
  return 'paragraph';
}

/**
 * Split Markdown into top-level semantic blocks while respecting fenced code blocks
 * and preserving exact character offsets (`markdown.slice(startChar, endChar) === text`).
 */
function splitMarkdownBlocksWithOffsets(markdown) {
  const src = String(markdown || '');
  if (!src) return [];

  const blocks = [];
  const len = src.length;
  let i = 0;

  while (i < len) {
    // Skip leading blank lines
    while (i < len && (src[i] === '\n' || src[i] === '\r')) i++;
    if (i >= len) break;

    const startChar = i;
    let inFence = false;
    let fenceMarker = '';

    while (i < len) {
      const nl = src.indexOf('\n', i);
      const lineEnd = nl === -1 ? len : nl;
      const line = src.slice(i, lineEnd);

      const trimmedLine = line.trim();
      if (!inFence && (trimmedLine.startsWith('```') || trimmedLine.startsWith('~~~'))) {
        inFence = true;
        fenceMarker = trimmedLine.slice(0, 3);
      } else if (inFence && trimmedLine.startsWith(fenceMarker)) {
        inFence = false;
        fenceMarker = '';
      }

      if (!inFence && nl !== -1 && src[nl + 1] === '\n') {
        i = nl;
        break;
      }

      i = nl === -1 ? len : nl + 1;
    }

    let endChar = i;
    while (endChar > startChar && (src[endChar - 1] === '\n' || src[endChar - 1] === '\r')) {
      endChar--;
    }

    if (endChar > startChar) {
      const text = src.slice(startChar, endChar);
      blocks.push({ startChar, endChar, text });
    }
  }

  return blocks;
}

/**
 * Apply an optional `maxTokens` budget by truncating cleanly at semantic block boundaries,
 * then generate verifiable character-offset Citation Anchors (`[C1]`, `[C2]`, ...).
 *
 * Invariant guaranteed for every returned anchor:
 *   `finalMarkdown.slice(anchor.startChar, anchor.endChar) === anchor.text`
 */
export function buildCitationsAndBudget(markdown, { sourceUrl, maxTokens = 16000, includeCitations = true } = {}) {
  const fullMarkdown = String(markdown || '').trim();
  const fullTokenEstimate = estimateTokens(fullMarkdown);
  const rawBlocks = splitMarkdownBlocksWithOffsets(fullMarkdown);

  let finalMarkdown = fullMarkdown;
  let truncated = false;
  let activeBlocks = rawBlocks;

  if (maxTokens > 0 && fullTokenEstimate > maxTokens && rawBlocks.length > 0) {
    let usedTokens = 0;
    const kept = [];
    for (const blk of rawBlocks) {
      const blkTokens = estimateTokens(blk.text) + (kept.length > 0 ? 1 : 0);
      if (kept.length > 0 && usedTokens + blkTokens > maxTokens) {
        truncated = true;
        break;
      }
      kept.push(blk);
      usedTokens += blkTokens;
      if (usedTokens >= maxTokens) {
        truncated = kept.length < rawBlocks.length;
        break;
      }
    }
    if (truncated && kept.length > 0) {
      const cutoff = kept[kept.length - 1].endChar;
      finalMarkdown = fullMarkdown.slice(0, cutoff);
      activeBlocks = kept;
    }
  }

  const tokenEstimate = estimateTokens(finalMarkdown);
  const citations = [];

  if (includeCitations) {
    let currentHeading = null;
    const cleanSource = String(sourceUrl || '').split('#')[0];
    let idx = 0;

    for (const blk of activeBlocks) {
      const blockType = classifyMarkdownBlock(blk.text);
      if (blockType === 'separator') continue;

      if (blockType === 'heading') {
        currentHeading = blk.text.replace(/^#+\s+/, '').trim();
      }

      idx += 1;
      const slug = slugifyHeading(currentHeading || blk.text.slice(0, 60));
      const excerpt = blk.text.length > 220 ? `${blk.text.slice(0, 217)}...` : blk.text;

      citations.push({
        id: `C${idx}`,
        index: idx,
        sectionHeading: currentHeading,
        blockType,
        startChar: blk.startChar,
        endChar: blk.endChar,
        charLength: blk.endChar - blk.startChar,
        tokenEstimate: estimateTokens(blk.text),
        text: blk.text,
        excerpt,
        sourceUrl: cleanSource || null,
        fragmentUrl: cleanSource && slug ? `${cleanSource}#${slug}` : cleanSource || null,
      });
    }
  }

  return {
    markdown: finalMarkdown,
    citations,
    truncated,
    tokenEstimate,
    fullTokenEstimate,
  };
}

/**
 * Canonicalize and deduplicate outbound HTTP(S) links:
 * strips UTM/click tracking query params, drops fragments, classifies internal vs external.
 */
export function canonicalizeOutboundLinks(rawLinks, pageUrl, maxLinks = 200) {
  let pageOrigin = null;
  let canonicalPageNoHash = null;
  try {
    const parsedPage = new URL(pageUrl);
    pageOrigin = parsedPage.origin;
    parsedPage.hash = '';
    canonicalPageNoHash = parsedPage.href;
  } catch {
    // ignore
  }

  const seen = new Map();

  for (const entry of rawLinks || []) {
    if (!entry || !entry.url) continue;
    let u;
    try {
      u = new URL(entry.url, pageUrl);
    } catch {
      continue;
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
    u.hash = '';
    for (const key of [...u.searchParams.keys()]) {
      if (TRACKING_PARAMS.has(key.toLowerCase())) {
        u.searchParams.delete(key);
      }
    }
    const canonical = u.href;
    if (canonical === canonicalPageNoHash) continue;

    const label = String(entry.text || '').replace(/\s+/g, ' ').trim();
    if (!seen.has(canonical)) {
      seen.set(canonical, {
        url: canonical,
        text: label || canonical,
        domain: u.hostname.toLowerCase(),
        internal: Boolean(pageOrigin && u.origin === pageOrigin),
      });
    } else if (label && seen.get(canonical).text === canonical) {
      seen.get(canonical).text = label;
    }

    if (seen.size >= maxLinks) break;
  }

  return [...seen.values()];
}
