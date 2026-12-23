import { decodeHtmlEntities } from './metadata.mjs';

const VOID_TAGS = new Set([
  'area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr',
]);

const RAW_TEXT_TAGS = new Set(['script', 'style', 'textarea', 'title']);

const ALWAYS_STRIP_TAGS = new Set([
  'script', 'style', 'noscript', 'template', 'svg', 'canvas', 'iframe', 'object', 'embed', 'head', 'audio', 'video',
]);

const BOILERPLATE_STRIP_TAGS = new Set(['nav', 'footer', 'aside']);

const BLOCK_TAGS = new Set([
  'address', 'article', 'aside', 'blockquote', 'dd', 'details', 'dialog', 'div', 'dl', 'dt',
  'fieldset', 'figcaption', 'figure', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
  'header', 'hgroup', 'hr', 'li', 'main', 'nav', 'ol', 'p', 'pre', 'section', 'summary',
  'table', 'tbody', 'td', 'tfoot', 'th', 'thead', 'tr', 'ul',
]);

function parseTagAttributes(attrStr) {
  const attrs = Object.create(null);
  if (!attrStr) return attrs;
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let m;
  while ((m = re.exec(attrStr)) !== null) {
    const key = m[1].toLowerCase();
    const val = m[2] ?? m[3] ?? m[4] ?? '';
    attrs[key] = decodeHtmlEntities(val);
  }
  return attrs;
}

/**
 * Lightweight zero-dependency single-pass HTML DOM builder.
 * Handles raw text tags (<script>, <style>), comments, void tags,
 * nested containers, and auto-closing list/table/paragraph tags without ReDoS.
 */
function parseHtmlToTree(html) {
  const root = { type: 'element', tag: 'root', attrs: {}, children: [] };
  const stack = [root];
  const len = html.length;
  let i = 0;

  function current() {
    return stack[stack.length - 1];
  }

  function autoCloseFor(nextTag) {
    const top = current();
    if (!top || top.tag === 'root') return;
    if (nextTag === 'li' && top.tag === 'li') {
      stack.pop();
    } else if ((nextTag === 'td' || nextTag === 'th') && (top.tag === 'td' || top.tag === 'th')) {
      stack.pop();
    } else if (nextTag === 'tr' && (top.tag === 'td' || top.tag === 'th' || top.tag === 'tr')) {
      while (stack.length > 1 && ['td', 'th', 'tr'].includes(current().tag)) stack.pop();
    } else if (BLOCK_TAGS.has(nextTag) && top.tag === 'p') {
      stack.pop();
    }
  }

  while (i < len) {
    const lt = html.indexOf('<', i);
    if (lt === -1) {
      const text = html.slice(i);
      if (text) current().children.push({ type: 'text', value: text });
      break;
    }

    if (lt > i) {
      current().children.push({ type: 'text', value: html.slice(i, lt) });
    }

    // Comment <!-- ... -->
    if (html.startsWith('<!--', lt)) {
      const end = html.indexOf('-->', lt + 4);
      i = end === -1 ? len : end + 3;
      continue;
    }

    // DOCTYPE / XML declaration / CDATA
    if (html[lt + 1] === '!' || html[lt + 1] === '?') {
      const gt = html.indexOf('>', lt + 2);
      i = gt === -1 ? len : gt + 1;
      continue;
    }

    // Closing tag </tag>
    if (html[lt + 1] === '/') {
      const gt = html.indexOf('>', lt + 2);
      if (gt === -1) break;
      const closeTag = html.slice(lt + 2, gt).trim().toLowerCase().split(/\s+/)[0];
      // Find matching open tag in stack (bounded search so malformed tags don't pop root)
      for (let s = stack.length - 1; s >= 1; s--) {
        if (stack[s].tag === closeTag) {
          stack.length = s;
          break;
        }
      }
      i = gt + 1;
      continue;
    }

    // Opening tag: scan carefully past quoted attributes so '>' inside attribute doesn't terminate tag
    let pos = lt + 1;
    let quote = null;
    while (pos < len) {
      const ch = html[pos];
      if (quote) {
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '>') {
        break;
      }
      pos++;
    }
    if (pos >= len) {
      current().children.push({ type: 'text', value: html.slice(lt) });
      break;
    }

    const rawTagInner = html.slice(lt + 1, pos).trim();
    const selfClosing = rawTagInner.endsWith('/');
    const cleanInner = selfClosing ? rawTagInner.slice(0, -1).trim() : rawTagInner;
    const tagMatch = /^([a-zA-Z][a-zA-Z0-9:-]*)([\s\S]*)$/.exec(cleanInner);
    if (!tagMatch) {
      // Treat stray '<' as literal text
      current().children.push({ type: 'text', value: '<' });
      i = lt + 1;
      continue;
    }

    const tag = tagMatch[1].toLowerCase();
    const attrs = parseTagAttributes(tagMatch[2]);
    autoCloseFor(tag);

    const node = { type: 'element', tag, attrs, children: [] };
    current().children.push(node);
    i = pos + 1;

    if (RAW_TEXT_TAGS.has(tag) && !selfClosing) {
      const closeRe = new RegExp(`</${tag}\\s*>`, 'i');
      const rest = html.slice(i);
      const closeMatch = closeRe.exec(rest);
      if (closeMatch) {
        if (closeMatch.index > 0) {
          node.children.push({ type: 'text', value: rest.slice(0, closeMatch.index) });
        }
        i += closeMatch.index + closeMatch[0].length;
      } else {
        i = len;
      }
      continue;
    }

    if (!selfClosing && !VOID_TAGS.has(tag)) {
      stack.push(node);
    }
  }

  return root;
}

function isHiddenElement(node) {
  if (!node || node.type !== 'element') return false;
  const attrs = node.attrs || {};
  if ('hidden' in attrs && attrs.hidden !== 'false') return true;
  if (String(attrs['aria-hidden'] || '').toLowerCase() === 'true') return true;
  const style = String(attrs.style || '').toLowerCase();
  if (/(?:^|;)\s*display\s*:\s*none\b/.test(style)) return true;
  if (/(?:^|;)\s*visibility\s*:\s*hidden\b/.test(style)) return true;
  return false;
}

function shouldSkipNode(node, stripBoilerplate) {
  if (node.type !== 'element') return false;
  if (ALWAYS_STRIP_TAGS.has(node.tag)) return true;
  if (stripBoilerplate) {
    if (BOILERPLATE_STRIP_TAGS.has(node.tag)) return true;
    if (isHiddenElement(node)) return true;
    const role = String(node.attrs?.role || '').toLowerCase();
    if (role === 'navigation' || role === 'contentinfo' || role === 'banner') {
      // Keep role="banner" if it explicitly contains an <h1>
      if (role === 'banner' && containsTag(node, 'h1')) return false;
      return true;
    }
  }
  return false;
}

function containsTag(node, targetTag) {
  if (!node || node.type !== 'element') return false;
  if (node.tag === targetTag) return true;
  for (const child of node.children || []) {
    if (containsTag(child, targetTag)) return true;
  }
  return false;
}

function findFirstElement(node, tagName) {
  if (!node || node.type !== 'element') return null;
  if (node.tag === tagName) return node;
  for (const child of node.children || []) {
    const found = findFirstElement(child, tagName);
    if (found) return found;
  }
  return null;
}

function extractRawText(node) {
  if (!node) return '';
  if (node.type === 'text') return decodeHtmlEntities(node.value);
  let out = '';
  for (const child of node.children || []) {
    if (child.type === 'element' && child.tag === 'br') {
      out += '\n';
    } else {
      out += extractRawText(child);
    }
  }
  return out;
}

function collapseInlineSpaces(text) {
  return String(text || '')
    .replace(/\u00a0/g, ' ')
    .replace(/[ \t\r\n]+/g, ' ');
}

function resolveHttpHref(href, baseUrl) {
  const s = String(href || '').trim();
  if (!s || s.startsWith('#') || /^(?:javascript|mailto|tel|data|blob):/i.test(s)) {
    return null;
  }
  try {
    const u = new URL(s, baseUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.href;
  } catch {
    return null;
  }
}

function detectCodeLanguage(preNode) {
  const candidates = [preNode.attrs?.class || '', preNode.attrs?.['data-lang'] || ''];
  for (const child of preNode.children || []) {
    if (child.type === 'element' && child.tag === 'code') {
      candidates.push(child.attrs?.class || '', child.attrs?.['data-lang'] || '');
    }
  }
  const joined = candidates.join(' ');
  const m = /(?:language-|lang-)([a-zA-Z0-9_+#.-]+)/i.exec(joined);
  return m ? m[1].toLowerCase() : '';
}

function hasBlockChild(node) {
  for (const child of node.children || []) {
    if (child.type === 'element') {
      if (BLOCK_TAGS.has(child.tag)) return true;
      if (hasBlockChild(child)) return true;
    }
  }
  return false;
}

function escapeTableCell(text) {
  return collapseInlineSpaces(text).trim().replace(/\|/g, '\\|');
}

function collectTableRows(tableNode, ctx) {
  const rows = [];

  function walk(node) {
    if (!node || node.type !== 'element') return;
    if (shouldSkipNode(node, ctx.stripBoilerplate)) return;
    if (node.tag === 'tr') {
      const cells = [];
      let isHeaderRow = false;
      for (const child of node.children || []) {
        if (child.type === 'element' && (child.tag === 'th' || child.tag === 'td')) {
          if (child.tag === 'th') isHeaderRow = true;
          const cellText = escapeTableCell(renderInlineChildren(child, ctx));
          cells.push(cellText);
        }
      }
      if (cells.length > 0) {
        rows.push({ isHeaderRow, cells });
      }
      return;
    }
    for (const child of node.children || []) {
      if (child.type === 'element' && child.tag !== 'table') {
        walk(child);
      }
    }
  }

  walk(tableNode);
  return rows;
}

function renderTable(tableNode, ctx) {
  const rows = collectTableRows(tableNode, ctx);
  if (rows.length === 0) return '';
  const colCount = Math.max(...rows.map((r) => r.cells.length));
  if (colCount === 0) return '';

  const padRow = (cells) => {
    const padded = [...cells];
    while (padded.length < colCount) padded.push('');
    return `| ${padded.join(' | ')} |`;
  };

  const lines = [];
  const header = rows[0].cells;
  lines.push(padRow(header));
  lines.push(`| ${Array.from({ length: colCount }, () => '---').join(' | ')} |`);
  for (let r = 1; r < rows.length; r++) {
    lines.push(padRow(rows[r].cells));
  }
  return lines.join('\n');
}

function renderList(listNode, ctx, depth = 0) {
  const ordered = listNode.tag === 'ol';
  const startNum = ordered && Number.isInteger(Number(listNode.attrs?.start)) ? Number(listNode.attrs.start) : 1;
  const indent = '  '.repeat(depth);
  const lines = [];
  let itemIdx = 0;

  for (const child of listNode.children || []) {
    if (child.type !== 'element' || child.tag !== 'li') continue;
    if (shouldSkipNode(child, ctx.stripBoilerplate)) continue;

    const marker = ordered ? `${startNum + itemIdx}. ` : '- ';
    itemIdx += 1;

    const inlineParts = [];
    const nestedLists = [];
    for (const liChild of child.children || []) {
      if (liChild.type === 'element' && (liChild.tag === 'ul' || liChild.tag === 'ol')) {
        const sub = renderList(liChild, ctx, depth + 1);
        if (sub) nestedLists.push(sub);
      } else {
        inlineParts.push(renderInlineNode(liChild, ctx));
      }
    }

    const itemText = collapseInlineSpaces(inlineParts.join('')).trim();
    if (itemText) {
      lines.push(`${indent}${marker}${itemText}`);
    }
    for (const sub of nestedLists) {
      lines.push(sub);
    }
  }

  return lines.join('\n');
}

function renderInlineNode(node, ctx) {
  if (!node) return '';
  if (node.type === 'text') {
    return collapseInlineSpaces(decodeHtmlEntities(node.value));
  }
  if (node.type !== 'element' || shouldSkipNode(node, ctx.stripBoilerplate)) {
    return '';
  }

  const tag = node.tag;
  if (tag === 'br') return '\n';
  if (tag === 'img') {
    const alt = String(node.attrs?.alt || '').trim();
    return alt ? alt : '';
  }
  if (tag === 'code') {
    const raw = extractRawText(node).replace(/\s+/g, ' ').trim();
    if (!raw) return '';
    return raw.includes('`') ? `\`\` ${raw} \`\`` : `\`${raw}\``;
  }
  if (tag === 'strong' || tag === 'b') {
    const inner = renderInlineChildren(node, ctx).trim();
    return inner ? `**${inner}**` : '';
  }
  if (tag === 'em' || tag === 'i') {
    const inner = renderInlineChildren(node, ctx).trim();
    return inner ? `*${inner}*` : '';
  }
  if (tag === 'del' || tag === 's') {
    const inner = renderInlineChildren(node, ctx).trim();
    return inner ? `~~${inner}~~` : '';
  }
  if (tag === 'a') {
    const resolved = resolveHttpHref(node.attrs?.href, ctx.baseUrl);
    const label = collapseInlineSpaces(renderInlineChildren(node, ctx)).trim();
    const fallbackLabel = String(node.attrs?.['aria-label'] || node.attrs?.title || '').trim();
    const finalLabel = label || fallbackLabel;
    if (resolved && finalLabel) {
      ctx.links.push({ url: resolved, text: finalLabel });
      return `[${finalLabel}](${resolved})`;
    }
    if (resolved) {
      ctx.links.push({ url: resolved, text: resolved });
      return `[${resolved}](${resolved})`;
    }
    return finalLabel;
  }

  return renderInlineChildren(node, ctx);
}

function renderInlineChildren(node, ctx) {
  let out = '';
  for (const child of node.children || []) {
    out += renderInlineNode(child, ctx);
  }
  return out;
}

function renderBlocks(node, ctx, outBlocks) {
  if (!node) return;
  if (node.type === 'text') {
    const txt = collapseInlineSpaces(decodeHtmlEntities(node.value)).trim();
    if (txt) outBlocks.push(txt);
    return;
  }
  if (node.type !== 'element' || shouldSkipNode(node, ctx.stripBoilerplate)) {
    return;
  }

  const tag = node.tag;

  // Headings h1-h6
  if (/^h[1-6]$/.test(tag)) {
    const level = Number(tag[1]);
    const text = collapseInlineSpaces(renderInlineChildren(node, ctx)).trim();
    if (text) {
      outBlocks.push(`${'#'.repeat(level)} ${text}`);
    }
    return;
  }

  // Fenced code blocks <pre>
  if (tag === 'pre') {
    const lang = detectCodeLanguage(node);
    const codeText = extractRawText(node).replace(/^\n+|\n+$/g, '');
    if (codeText) {
      const fence = codeText.includes('```') ? '~~~~' : '```';
      outBlocks.push(`${fence}${lang}\n${codeText}\n${fence}`);
    }
    return;
  }

  // Tables
  if (tag === 'table') {
    const tableMd = renderTable(node, ctx);
    if (tableMd) outBlocks.push(tableMd);
    return;
  }

  // Lists
  if (tag === 'ul' || tag === 'ol') {
    const listMd = renderList(node, ctx, 0);
    if (listMd) outBlocks.push(listMd);
    return;
  }

  // Blockquotes
  if (tag === 'blockquote') {
    const subBlocks = [];
    for (const child of node.children || []) {
      renderBlocks(child, ctx, subBlocks);
    }
    const combined = subBlocks.join('\n\n').trim();
    if (combined) {
      const quoted = combined
        .split('\n')
        .map((line) => (line.trim() ? `> ${line}` : '>'))
        .join('\n');
      outBlocks.push(quoted);
    }
    return;
  }

  // Horizontal rule
  if (tag === 'hr') {
    outBlocks.push('---');
    return;
  }

  // Paragraphs
  if (tag === 'p') {
    const text = collapseInlineSpaces(renderInlineChildren(node, ctx)).trim();
    if (text) outBlocks.push(text);
    return;
  }

  // Anchor wrapping block-level cards (e.g. <a href="/tool"><h3>Title</h3><p>Desc</p></a>)
  if (tag === 'a' && hasBlockChild(node)) {
    const resolved = resolveHttpHref(node.attrs?.href, ctx.baseUrl);
    const subBlocks = [];
    for (const child of node.children || []) {
      renderBlocks(child, ctx, subBlocks);
    }
    if (subBlocks.length > 0) {
      const firstLine = subBlocks[0].replace(/^#+\s*/, '').trim();
      if (resolved) {
        ctx.links.push({ url: resolved, text: firstLine || resolved });
        subBlocks.push(`[Link](${resolved})`);
      }
      outBlocks.push(subBlocks.join('\n\n'));
    }
    return;
  }

  // Generic container (div, section, article, main, header, body, dl, figure, etc.)
  // Group consecutive inline children into clean paragraphs, flush around block children.
  let inlineBuf = [];
  const flushInline = () => {
    if (inlineBuf.length === 0) return;
    const text = collapseInlineSpaces(inlineBuf.join('')).trim();
    if (text) outBlocks.push(text);
    inlineBuf = [];
  };

  for (const child of node.children || []) {
    if (child.type === 'element' && (BLOCK_TAGS.has(child.tag) || (child.tag === 'a' && hasBlockChild(child)))) {
      flushInline();
      renderBlocks(child, ctx, outBlocks);
    } else {
      inlineBuf.push(renderInlineNode(child, ctx));
    }
  }
  flushInline();
}

function collectRawLinks(node, baseUrl, links) {
  if (!node || node.type !== 'element') return;
  if (ALWAYS_STRIP_TAGS.has(node.tag)) return;
  if (node.tag === 'a' && node.attrs?.href) {
    const resolved = resolveHttpHref(node.attrs.href, baseUrl);
    if (resolved) {
      const label = collapseInlineSpaces(extractRawText(node)).trim() || node.attrs['aria-label'] || resolved;
      links.push({ url: resolved, text: label });
    }
  }
  for (const child of node.children || []) {
    collectRawLinks(child, baseUrl, links);
  }
}

/**
 * Convert raw HTML into clean LLM-ready Markdown + extracted links.
 */
export function htmlToAgentMarkdown(html, { baseUrl = 'https://example.com/', stripBoilerplate = true } = {}) {
  const tree = parseHtmlToTree(String(html || ''));
  const bodyNode = findFirstElement(tree, 'body') || tree;

  // Prefer <main> or <article> only if it carries substantial body content while not dropping an outer <h1>
  const mainNode = findFirstElement(bodyNode, 'main') || findFirstElement(bodyNode, 'article');
  let targetRoot = bodyNode;
  let prependedH1 = null;

  if (stripBoilerplate && mainNode) {
    const mainTextLen = extractRawText(mainNode).trim().length;
    const bodyTextLen = extractRawText(bodyNode).trim().length;
    if (mainTextLen >= 200 && mainTextLen >= bodyTextLen * 0.45) {
      targetRoot = mainNode;
      if (!containsTag(mainNode, 'h1')) {
        const outerH1 = findFirstElement(bodyNode, 'h1');
        if (outerH1) {
          const h1Text = collapseInlineSpaces(extractRawText(outerH1)).trim();
          if (h1Text) prependedH1 = `# ${h1Text}`;
        }
      }
    }
  }

  const ctx = {
    baseUrl,
    stripBoilerplate,
    links: [],
  };

  const blocks = [];
  if (prependedH1) blocks.push(prependedH1);
  renderBlocks(targetRoot, ctx, blocks);

  // Also gather any canonical links found in body if ctx.links is sparse
  if (ctx.links.length === 0) {
    collectRawLinks(bodyNode, baseUrl, ctx.links);
  }

  // Normalize consecutive duplicate blocks & clean spacing
  const cleanedBlocks = [];
  for (const rawBlock of blocks) {
    const b = String(rawBlock || '')
      .replace(/[ \t]+\n/g, '\n')
      .replace(/\n{3,}/g, '\n\n')
      .trim();
    if (!b) continue;
    cleanedBlocks.push(b);
  }

  const markdown = cleanedBlocks.join('\n\n').trim();
  return {
    markdown,
    rawLinks: ctx.links,
  };
}

function collectJsonUrls(value, links, parentKey = '') {
  if (typeof value === 'string') {
    if (/^https?:\/\/[^\s"'<>]+$/i.test(value.trim())) {
      links.push({ url: value.trim(), text: parentKey || value.trim() });
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectJsonUrls(item, links, parentKey);
    return;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      collectJsonUrls(v, links, k);
    }
  }
}

/**
 * Convert a JSON API / MCP discovery endpoint (such as https://ourano.us/mcp)
 * into clean LLM-ready Markdown + extracted links + structured summary metadata.
 */
export function jsonToAgentMarkdown(rawText, { baseUrl = 'https://example.com/' } = {}) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return {
      markdown: `\`\`\`json\n${String(rawText || '').trim()}\n\`\`\``,
      rawLinks: [],
      title: null,
      description: null,
    };
  }

  const rawLinks = [];
  collectJsonUrls(parsed, rawLinks);

  const blocks = [];
  const title =
    (typeof parsed?.title === 'string' && parsed.title.trim()) ||
    (typeof parsed?.name === 'string' && parsed.name.trim()) ||
    (typeof parsed?.info?.title === 'string' && parsed.info.title.trim()) ||
    new URL(baseUrl).hostname;
  const description =
    (typeof parsed?.description === 'string' && parsed.description.trim()) ||
    (typeof parsed?.info?.description === 'string' && parsed.info.description.trim()) ||
    null;

  blocks.push(`# ${title}`);
  if (description) blocks.push(description);

  // Render key metadata fields as a clean Markdown table when object has scalar properties
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const scalarRows = [];
    for (const [k, v] of Object.entries(parsed)) {
      if (k === 'title' || k === 'description') continue;
      if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
        scalarRows.push(`| ${k} | ${String(v).replace(/\|/g, '\\|')} |`);
      }
    }
    if (scalarRows.length > 0) {
      blocks.push(`## Overview\n\n| Field | Value |\n| --- | --- |\n${scalarRows.slice(0, 20).join('\n')}`);
    }

    // Special rich formatting for MCP tools arrays
    if (Array.isArray(parsed.tools) && parsed.tools.length > 0) {
      const toolLines = ['## Tools'];
      for (const tool of parsed.tools.slice(0, 50)) {
        const name = tool?.name || 'unnamed_tool';
        const desc = String(tool?.description || '').replace(/\s+/g, ' ').trim();
        toolLines.push(`- **\`${name}\`**${desc ? `: ${desc}` : ''}`);
      }
      blocks.push(toolLines.join('\n'));
    }

    // Endpoints object
    if (parsed.endpoints && typeof parsed.endpoints === 'object' && !Array.isArray(parsed.endpoints)) {
      const epLines = ['## Endpoints'];
      for (const [k, v] of Object.entries(parsed.endpoints)) {
        if (typeof v === 'string') {
          epLines.push(`- **${k}**: [${v}](${v})`);
        }
      }
      if (epLines.length > 1) blocks.push(epLines.join('\n'));
    }
  }

  const prettyJson = JSON.stringify(parsed, null, 2);
  blocks.push(`## Structured JSON Payload\n\n\`\`\`json\n${prettyJson}\n\`\`\``);

  return {
    markdown: blocks.join('\n\n').trim(),
    rawLinks,
    title,
    description,
  };
}
