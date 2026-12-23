# Web-to-Agent Citation JSON & Structured Markdown Extractor

Zero-browser, zero-bloat **Node.js 22 ESM** Apify Actor built for **RAG pipelines, AI coding agents, research copilots, and MCP tool servers**. Converts any public web page (HTML, Markdown, plain text, or JSON endpoint) into token-efficient **LLM-ready Markdown** paired with **exact character-offset Citation Anchors**, **OpenGraph / JSON-LD metadata**, **deduplicated outbound canonical links**, and **exact token budget estimates**.

## Why Agents Prefer This Over Raw Scrapers

- **Zero Browser Overhead**: Pure HTTP `fetch()` on Node.js 22 ESM — sub-second latency, `< 50 MB` RAM, maximizing Pay-Per-Event margin with zero Chromium cold starts.
- **Strict SSRF Defense**: Blocks localhost, RFC 1918, CGNAT, link-local / cloud metadata (`169.254.169.254`), IPv6 loopback/ULA/link-local, non-HTTP(S) schemes, private DNS targets, and private redirect hops.
- **Boilerplate Stripping + Semantic HTML -> Markdown**: Strips `<script>`, `<style>`, `<noscript>`, `<svg>`, `<nav>`, and `<footer>`, then cleanly converts `h1–h6`, `p`, `pre/code`, `table`, `ul/ol`, `blockquote`, `a`, `strong/em`, and `hr` into clean GFM Markdown.
- **Verifiable Character-Offset Citation Anchors (`[C1]`, `[C2]`, ...)**: Every citation anchor satisfies `markdown.slice(anchor.startChar, anchor.endChar) === anchor.text` with section heading, block type, token count, and canonical fragment URL.
- **Token Budget Control (`maxTokens`)**: Truncates cleanly at semantic block boundaries while preserving citation offset integrity.
- **Structured Metadata & Canonical Links**: Extracts `<title>`, `<meta description>`, `<link rel="canonical">`, OpenGraph (`og:*`), Twitter Cards, Schema.org JSON-LD blocks, and UTM-cleaned canonical outbound links.

## Pay-Per-Event (PPE) Pricing

| Event Key | Price (USD) | Description |
| :--- | :---: | :--- |
| `apify-actor-start` | `$0.005` | Flat initialization fee per Actor run (synthetic) |
| `page-extracted` *(primary)* | `$0.010` | Per extracted URL (Markdown + Citation JSON + Metadata + Links) |

> 80% creator revenue share on Apify Store — disbursed via **PayPal**, **Wise**, or **SWIFT wire** (no Stripe Connect requirement).

## Standalone CLI Usage (Node.js 22+)

```bash
node src/main.mjs \
  --urls https://shah-limon.github.io/devcrypto-hub/,https://ourano.us/mcp \
  --max-tokens 16000 \
  --out ./storage
```

## Example Output Record

```json
{
  "inputUrl": "https://shah-limon.github.io/devcrypto-hub/",
  "finalUrl": "https://shah-limon.github.io/devcrypto-hub/",
  "canonicalUrl": "https://shah-limon.github.io/devcrypto-hub/",
  "status": 200,
  "contentType": "text/html",
  "title": "DevCrypto & AI Efficiency Studio Hub",
  "markdown": "# DevCrypto & AI Efficiency Studio Hub\n\n...",
  "citations": [
    {
      "id": "C1",
      "index": 1,
      "sectionHeading": "DevCrypto & AI Efficiency Studio Hub",
      "blockType": "heading",
      "startChar": 0,
      "endChar": 38,
      "charLength": 38,
      "tokenEstimate": 9,
      "text": "# DevCrypto & AI Efficiency Studio Hub",
      "excerpt": "# DevCrypto & AI Efficiency Studio Hub",
      "sourceUrl": "https://shah-limon.github.io/devcrypto-hub/",
      "fragmentUrl": "https://shah-limon.github.io/devcrypto-hub/#devcrypto-ai-efficiency-studio-hub"
    }
  ],
  "metadata": {
    "title": "...",
    "description": "...",
    "canonicalUrl": "...",
    "openGraph": { "title": "...", "type": "website" },
    "twitter": { "card": "summary_large_image" },
    "jsonLd": { "count": 0, "types": [], "items": [] }
  },
  "outboundLinks": [
    { "url": "https://...", "text": "...", "domain": "...", "internal": false }
  ],
  "tokenEstimate": 1420,
  "stats": {
    "rawBytes": 65900,
    "markdownBytes": 5412,
    "compressionRatio": 12.18,
    "charCount": 5400,
    "wordCount": 780,
    "lineCount": 132,
    "citationCount": 24,
    "outboundLinkCount": 18
  }
}
```

## Deploy to Apify Store

```bash
node --test test/extractor.test.mjs
apify login
apify push
```
