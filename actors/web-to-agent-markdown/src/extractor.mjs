import { buildCitationsAndBudget, canonicalizeOutboundLinks } from './citations.mjs';
import { htmlToAgentMarkdown, jsonToAgentMarkdown } from './markdown.mjs';
import { extractHtmlMetadata } from './metadata.mjs';
import { assertSafePublicUrl } from './ssrf.mjs';

const MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB cap to keep RAM < 80 MB
const MAX_REDIRECTS = 5;

async function readStreamWithLimit(response, maxBytes = MAX_RESPONSE_BYTES) {
  if (!response.body) {
    const text = await response.text();
    const buf = Buffer.from(text, 'utf8');
    return {
      text: buf.length > maxBytes ? buf.subarray(0, maxBytes).toString('utf8') : text,
      byteLength: Math.min(buf.length, maxBytes),
      bytesTruncated: buf.length > maxBytes,
    };
  }

  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  let bytesTruncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = Buffer.from(value);
      if (total + chunk.length > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(chunk.subarray(0, remaining));
          total += remaining;
        }
        bytesTruncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    reader.releaseLock();
  }

  return {
    text: Buffer.concat(chunks).toString('utf8'),
    byteLength: total,
    bytesTruncated,
  };
}

/**
 * Fetch a public URL safely using manual redirect handling so every redirect hop
 * passes full SSRF + DNS private-IP verification.
 */
async function fetchPublicDocument(
  rawUrl,
  { requestTimeoutMs = 12_000, userAgent = 'WebToAgentMarkdown/1.0 (+https://apify.com)', allowLoopback = false } = {},
) {
  let currentParsed = await assertSafePublicUrl(rawUrl, { allowLoopback });
  const redirectChain = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), requestTimeoutMs);
    let res;
    try {
      res = await fetch(currentParsed.href, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': userAgent,
          Accept: 'text/html,application/xhtml+xml,application/json,text/markdown,text/plain;q=0.9,*/*;q=0.5',
          'Accept-Language': 'en-US,en;q=0.9',
        },
        signal: controller.signal,
      });
    } catch (err) {
      clearTimeout(timer);
      throw new Error(`Fetch failed for ${currentParsed.href}: ${err?.message || err}`);
    }

    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      clearTimeout(timer);
      await res.body?.cancel?.().catch(() => {});
      if (hop === MAX_REDIRECTS) {
        throw new Error(`Too many redirects (>${MAX_REDIRECTS}) while fetching ${rawUrl}`);
      }
      const nextRaw = new URL(res.headers.get('location'), currentParsed.href).href;
      redirectChain.push({ status: res.status, from: currentParsed.href, to: nextRaw });
      currentParsed = await assertSafePublicUrl(nextRaw, { allowLoopback });
      continue;
    }

    try {
      const contentTypeHeader = res.headers.get('content-type') || 'application/octet-stream';
      const { text, byteLength, bytesTruncated } = await readStreamWithLimit(res, MAX_RESPONSE_BYTES);
      clearTimeout(timer);
      return {
        ok: res.ok,
        status: res.status,
        finalUrl: currentParsed.href,
        contentType: contentTypeHeader.split(';')[0].trim().toLowerCase(),
        contentTypeHeader,
        text,
        byteLength,
        bytesTruncated,
        redirectChain,
      };
    } catch (err) {
      clearTimeout(timer);
      throw err;
    }
  }

  throw new Error(`Failed to fetch ${rawUrl}`);
}

/**
 * Extract clean LLM-ready Markdown, character-offset Citation Anchors,
 * OpenGraph/JSON-LD metadata, outbound canonical links, and exact token estimates
 * from a single public HTTP(S) URL.
 */
export async function extractPage(
  inputEntry,
  {
    maxTokens = 16000,
    stripBoilerplate = true,
    includeCitations = true,
    includeMetadata = true,
    includeLinks = true,
    requestTimeoutMs = 12_000,
    userAgent = 'WebToAgentMarkdown/1.0 (+https://apify.com)',
    allowLoopback = false,
  } = {},
) {
  const inputUrl = typeof inputEntry === 'string' ? inputEntry.trim() : String(inputEntry?.url || '').trim();
  const startedAt = Date.now();
  const fetched = await fetchPublicDocument(inputUrl, { requestTimeoutMs, userAgent, allowLoopback });

  if (!fetched.ok) {
    throw new Error(`HTTP ${fetched.status} received from ${fetched.finalUrl}`);
  }

  const isJson =
    fetched.contentType.includes('json') ||
    (!fetched.contentType.includes('html') && /^[\s]*[{\[]/.test(fetched.text));
  const isHtml =
    fetched.contentType.includes('html') ||
    fetched.contentType.includes('xhtml') ||
    (!isJson && /<!doctype\s+html|<html\b|<body\b/i.test(fetched.text.slice(0, 1024)));

  let rawMarkdown = '';
  let rawLinks = [];
  let metadata = {
    title: null,
    description: null,
    canonicalUrl: fetched.finalUrl,
    lang: null,
    author: null,
    publishedTime: null,
    modifiedTime: null,
    keywords: null,
    robots: null,
    openGraph: {},
    twitter: {},
    jsonLd: { count: 0, types: [], items: [] },
  };

  if (isHtml) {
    metadata = extractHtmlMetadata(fetched.text, fetched.finalUrl);
    const converted = htmlToAgentMarkdown(fetched.text, {
      baseUrl: fetched.finalUrl,
      stripBoilerplate,
    });
    rawMarkdown = converted.markdown;
    rawLinks = converted.rawLinks;
    // Prepend document <title> as H1 if page body lacked any H1
    if (metadata.title && !/^#\s+/m.test(rawMarkdown)) {
      rawMarkdown = `# ${metadata.title}\n\n${rawMarkdown}`.trim();
    }
  } else if (isJson) {
    const converted = jsonToAgentMarkdown(fetched.text, { baseUrl: fetched.finalUrl });
    rawMarkdown = converted.markdown;
    rawLinks = converted.rawLinks;
    metadata.title = converted.title;
    metadata.description = converted.description;
  } else {
    // Plain text / text/markdown
    rawMarkdown = fetched.text.replace(/\r\n/g, '\n').trim();
    const firstHeading = /^#\s+(.+)$/m.exec(rawMarkdown);
    metadata.title = firstHeading ? firstHeading[1].trim() : new URL(fetched.finalUrl).hostname;
    const urlRe = /https?:\/\/[^\s)>"'`]+/g;
    let m;
    while ((m = urlRe.exec(rawMarkdown)) !== null) {
      rawLinks.push({ url: m[0], text: m[0] });
    }
  }

  const canonicalUrl = metadata.canonicalUrl || fetched.finalUrl;
  const budgeted = buildCitationsAndBudget(rawMarkdown, {
    sourceUrl: canonicalUrl,
    maxTokens: Number(maxTokens) || 0,
    includeCitations,
  });

  const outboundLinks = includeLinks ? canonicalizeOutboundLinks(rawLinks, fetched.finalUrl) : [];
  const markdownBytes = Buffer.byteLength(budgeted.markdown, 'utf8');
  const wordCount = budgeted.markdown ? budgeted.markdown.split(/\s+/).filter(Boolean).length : 0;
  const lineCount = budgeted.markdown ? budgeted.markdown.split('\n').length : 0;
  const compressionRatio =
    markdownBytes > 0 ? Number((fetched.byteLength / markdownBytes).toFixed(2)) : 0;

  return {
    inputUrl,
    finalUrl: fetched.finalUrl,
    canonicalUrl,
    status: fetched.status,
    contentType: fetched.contentType,
    title: metadata.title,
    description: metadata.description,
    markdown: budgeted.markdown,
    ...(includeCitations ? { citations: budgeted.citations } : {}),
    citationCount: budgeted.citations.length,
    ...(includeMetadata ? { metadata } : {}),
    ...(includeLinks ? { outboundLinks } : {}),
    outboundLinkCount: outboundLinks.length,
    tokenEstimate: budgeted.tokenEstimate,
    fullTokenEstimate: budgeted.fullTokenEstimate,
    truncated: budgeted.truncated,
    stats: {
      rawBytes: fetched.byteLength,
      markdownBytes,
      compressionRatio,
      charCount: budgeted.markdown.length,
      wordCount,
      lineCount,
      citationCount: budgeted.citations.length,
      outboundLinkCount: outboundLinks.length,
      redirects: fetched.redirectChain.length,
      latencyMs: Date.now() - startedAt,
    },
    extractedAt: new Date().toISOString(),
  };
}

/**
 * Concurrency-bounded batch extractor with PPE budget-limit stop callback.
 */
export async function extractBatch(startUrls, options = {}, onResult = null) {
  const urls = (Array.isArray(startUrls) ? startUrls : [])
    .map((entry) => (typeof entry === 'string' ? entry.trim() : String(entry?.url || '').trim()))
    .filter(Boolean);

  const concurrency = Math.max(1, Math.min(30, Number(options.maxConcurrency || 5)));
  const results = [];
  let cursor = 0;
  let stopped = false;

  async function worker() {
    while (!stopped) {
      const idx = cursor++;
      if (idx >= urls.length) break;
      const targetUrl = urls[idx];
      let record;
      try {
        record = await extractPage(targetUrl, options);
      } catch (err) {
        record = {
          inputUrl: targetUrl,
          finalUrl: null,
          canonicalUrl: null,
          status: 0,
          contentType: null,
          title: null,
          description: null,
          markdown: '',
          citations: [],
          citationCount: 0,
          metadata: null,
          outboundLinks: [],
          outboundLinkCount: 0,
          tokenEstimate: 0,
          fullTokenEstimate: 0,
          truncated: false,
          error: String(err?.message || err),
          extractedAt: new Date().toISOString(),
        };
      }

      results.push(record);
      if (typeof onResult === 'function') {
        const res = await onResult(record);
        if (res?.stop) {
          stopped = true;
          break;
        }
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, urls.length || 1) }, () => worker()));
  return results;
}
