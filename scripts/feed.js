/* global hexo */
'use strict';

/**
 * Feed helpers for hexo-generator-feed.
 *
 * 1. Summaries without an explicit excerpt.
 *    With `feed.content: false` the plugin uses `post.description`, then
 *    `post.intro`, then `post.excerpt`, and finally cuts `post.content` at
 *    `content_limit` characters — that last fallback slices raw HTML and can
 *    cut a tag in half. Posts that never wrote `<!-- more -->` get a plain-text
 *    `intro` instead: tags stripped, code blocks dropped, entities decoded.
 *
 * 2. Absolute links.
 *    Whatever HTML does end up in the feed keeps the relative URLs the site
 *    uses (`<img src="intro.png">`). A reader resolves those against the feed
 *    document, i.e. `https://site/intro.png`, which 404s; after the generator
 *    has run they are resolved against each entry's own permalink instead.
 */

const RELATIVE_START = /^([a-z][a-z0-9+.-]*:|\/\/|\/|#)/i;
const SUMMARY_LIMIT = 300; // no excerpt written: first N chars of the body
const EXCERPT_LIMIT = 800; // an explicit excerpt is kept, up to this

function decodeEntities(str) {
  return str
    .replace(/&#x([0-9a-f]+);/gi, (m, hex) => {
      const code = parseInt(hex, 16);
      return code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m;
    })
    .replace(/&#(\d+);/g, (m, dec) => {
      const code = parseInt(dec, 10);
      return code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : m;
    })
    .replace(/&nbsp;/gi, ' ')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&apos;|&#39;/gi, "'")
    .replace(/&amp;/gi, '&');
}

/** Strip a rendered fragment down to one line of plain text. */
function toPlainText(html) {
  const text = String(html || '')
    .replace(/<section class="footnotes">[\s\S]*?<\/section>/gi, ' ')
    .replace(/<figure[\s\S]*?<\/figure>/gi, ' ')
    .replace(/<pre[\s\S]*?<\/pre>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return decodeEntities(text).replace(/\s+/g, ' ').trim();
}

function truncate(text, limit) {
  return text.length > limit ? `${text.slice(0, limit).trimEnd()}…` : text;
}

/**
 * The feed carries a one-line summary: the author's own `excerpt:` when there
 * is one, otherwise the beginning of the body. Both are flattened to plain
 * text — a front-matter excerpt is markdown source, and raw markdown in a feed
 * summary reads like a bug.
 */
function feedSummary(post) {
  const excerpt = post.excerpt ? String(post.excerpt).trim() : '';

  if (excerpt) {
    let html = excerpt;
    // an excerpt from `<!-- more -->` is already HTML; a front-matter one is not
    if (String(post.content || '').indexOf('<span id="more"></span>') === -1) {
      try {
        html = hexo.render.renderSync({ text: excerpt, engine: 'markdown' });
      } catch (e) {
        /* keep the raw text */
      }
    }
    return truncate(toPlainText(html), EXCERPT_LIMIT);
  }

  return truncate(toPlainText(post.content), SUMMARY_LIMIT);
}

// After Hexo's own before_generate work (post rendering is priority 10), so
// `post.content` is already HTML here.
hexo.extend.filter.register(
  'before_generate',
  function () {
    const feed = hexo.config.feed;
    if (!feed || feed.content) return; // full-content feeds need nothing

    hexo.locals.get('posts').forEach((post) => {
      if (post.description) return; // an explicit description always wins
      const summary = feedSummary(post);
      if (summary) post.intro = summary;
    });
  },
  11
);

function readStream(stream) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    stream.on('data', (chunk) => chunks.push(chunk));
    stream.on('end', () => resolve(chunks.join('')));
    stream.on('error', reject);
  });
}

function absolutizeLinks(html, base) {
  return html.replace(/\b(src|href)="([^"]*)"/g, (whole, attr, value) => {
    if (!value || RELATIVE_START.test(value)) return whole;
    try {
      return `${attr}="${new URL(value, base).toString()}"`;
    } catch (e) {
      return whole;
    }
  });
}

function absolutizeFeed(xml) {
  // Atom: the entry id is its permalink.
  let out = xml.replace(/<entry>[\s\S]*?<\/entry>/g, (entry) => {
    const id = /<id>([^<]+)<\/id>/.exec(entry);
    return id ? absolutizeLinks(entry, id[1].trim()) : entry;
  });

  // RSS 2.0: same idea, the link is the permalink.
  out = out.replace(/<item>[\s\S]*?<\/item>/g, (item) => {
    const link = /<link>([^<]+)<\/link>/.exec(item);
    return link ? absolutizeLinks(item, link[1].trim()) : item;
  });

  return out;
}

hexo.extend.filter.register('after_generate', function () {
  const feed = hexo.config.feed;
  if (!feed) return;

  const paths = [].concat(feed.path || (feed.type === 'rss2' ? 'rss2.xml' : 'atom.xml'));

  return Promise.all(
    paths.map((feedPath) => {
      const stream = hexo.route.get(feedPath);
      if (!stream) return null;
      return readStream(stream).then((xml) => {
        const fixed = absolutizeFeed(xml);
        if (fixed !== xml) hexo.route.set(feedPath, fixed);
      });
    })
  );
});
