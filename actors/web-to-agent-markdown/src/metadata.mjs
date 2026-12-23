const NAMED_ENTITIES = Object.freeze({
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ensp: ' ',
  emsp: ' ',
  thinsp: ' ',
  ndash: '–',
  mdash: '—',
  hellip: '…',
  copy: '©',
  reg: '®',
  trade: '™',
  middot: '·',
  bull: '•',
  lsquo: '‘',
  rsquo: '’',
  ldquo: '“',
  rdquo: '”',
  laquo: '«',
  raquo: '»',
  rarr: '→',
  larr: '←',
  uarr: '↑',
  darr: '↓',
  harr: '↔',
  times: '×',
  divide: '÷',
  plusmn: '±',
  euro: '€',
  pound: '£',
  yen: '¥',
  cent: '¢',
  sect: '§',
  deg: '°',
});

/**
 * Decode standard HTML5 named, decimal, and hexadecimal character references.
 */
export function decodeHtmlEntities(input) {
  if (!input || typeof input !== 'string' || !input.includes('&')) return String(input || '');
  return input.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z][a-zA-Z0-9]+);/g, (full, entity) => {
    if (entity[0] === '#') {
      const codePoint =
        entity[1] === 'x' || entity[1] === 'X'
          ? parseInt(entity.slice(2), 16)
          : parseInt(entity.slice(1), 10);
      if (!Number.isInteger(codePoint) || codePoint <= 0 || codePoint > 0x10ffff) {
        return full;
      }
      try {
        return String.fromCodePoint(codePoint);
      } catch {
        return full;
      }
    }
    const lower = entity.toLowerCase();
    return Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, lower) ? NAMED_ENTITIES[lower] : full;
  });
}

function parseAttributes(tagBody) {
  const attrs = Object.create(null);
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(tagBody)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs[key] = decodeHtmlEntities(val).trim();
  }
  return attrs;
}

function resolveOptionalUrl(raw, baseUrl) {
  const s = String(raw || '').trim();
  if (!s) return null;
  try {
    const resolved = new URL(s, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return null;
    return resolved.href;
  } catch {
    return null;
  }
}

function collectJsonLdTypes(node, typesSet) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdTypes(item, typesSet);
    return;
  }
  const t = node['@type'];
  if (typeof t === 'string' && t.trim()) {
    typesSet.add(t.trim());
  } else if (Array.isArray(t)) {
    for (const item of t) {
      if (typeof item === 'string' && item.trim()) typesSet.add(item.trim());
    }
  }
  if (Array.isArray(node['@graph'])) {
    collectJsonLdTypes(node['@graph'], typesSet);
  }
}

/**
 * Extract structured page metadata from HTML:
 * `<title>`, `<html lang>`, `<meta>`, `<link rel="canonical">`, OpenGraph (`og:*`),
 * Twitter Cards (`twitter:*`), and JSON-LD Schema.org blocks.
 */
export function extractHtmlMetadata(html, baseUrl) {
  const rawHtml = String(html || '');
  const htmlTagMatch = /<html\b([^>]*)>/i.exec(rawHtml);
  const htmlAttrs = htmlTagMatch ? parseAttributes(htmlTagMatch[1]) : {};

  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(rawHtml);
  const titleTag = titleMatch ? decodeHtmlEntities(titleMatch[1]).replace(/\s+/g, ' ').trim() : null;

  const openGraph = {};
  const twitter = {};
  let description = null;
  let author = null;
  let publishedTime = null;
  let modifiedTime = null;
  let keywords = null;
  let robots = null;

  const metaRe = /<meta\b([^>]*?)\/?>/gi;
  let metaMatch;
  while ((metaMatch = metaRe.exec(rawHtml)) !== null) {
    const attrs = parseAttributes(metaMatch[1]);
    const content = attrs.content || '';
    if (!content) continue;
    const key = (attrs.property || attrs.name || '').toLowerCase();
    if (!key) continue;

    if (key.startsWith('og:')) {
      const ogKey = key.slice(3);
      if (ogKey) openGraph[ogKey] = content;
    } else if (key.startsWith('twitter:')) {
      const twKey = key.slice(8);
      if (twKey) twitter[twKey] = content;
    } else if (key === 'description' && !description) {
      description = content;
    } else if (key === 'author' && !author) {
      author = content;
    } else if ((key === 'article:published_time' || key === 'pubdate' || key === 'date') && !publishedTime) {
      publishedTime = content;
    } else if (key === 'article:modified_time' && !modifiedTime) {
      modifiedTime = content;
    } else if (key === 'keywords' && !keywords) {
      keywords = content;
    } else if (key === 'robots' && !robots) {
      robots = content;
    }
  }

  let canonicalUrl = null;
  const linkRe = /<link\b([^>]*?)\/?>/gi;
  let linkMatch;
  while ((linkMatch = linkRe.exec(rawHtml)) !== null) {
    const attrs = parseAttributes(linkMatch[1]);
    const rels = String(attrs.rel || '')
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean);
    if (rels.includes('canonical') && attrs.href && !canonicalUrl) {
      canonicalUrl = resolveOptionalUrl(attrs.href, baseUrl);
    }
  }

  if (!canonicalUrl && openGraph.url) {
    canonicalUrl = resolveOptionalUrl(openGraph.url, baseUrl);
  }

  // Extract JSON-LD blocks
  const jsonLdItems = [];
  const jsonLdTypes = new Set();
  const ldRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let ldMatch;
  while ((ldMatch = ldRe.exec(rawHtml)) !== null) {
    const attrs = parseAttributes(ldMatch[1]);
    if (!/application\/ld\+json/i.test(attrs.type || '')) continue;
    const rawJson = ldMatch[2].trim();
    if (!rawJson) continue;
    try {
      const parsed = JSON.parse(rawJson);
      jsonLdItems.push(parsed);
      collectJsonLdTypes(parsed, jsonLdTypes);
    } catch {
      // Ignore malformed JSON-LD blocks safely
    }
  }

  return {
    title: titleTag || openGraph.title || twitter.title || null,
    description: description || openGraph.description || twitter.description || null,
    canonicalUrl: canonicalUrl || baseUrl || null,
    lang: htmlAttrs.lang || null,
    author,
    publishedTime,
    modifiedTime,
    keywords,
    robots,
    openGraph,
    twitter,
    jsonLd: {
      count: jsonLdItems.length,
      types: [...jsonLdTypes],
      items: jsonLdItems,
    },
  };
}
