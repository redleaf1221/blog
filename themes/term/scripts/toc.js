/* global hexo */
'use strict';

/**
 * Table of contents.
 *
 * The TOC is rendered once at build time from the same HTML that becomes the
 * article body. The browser only has to track which entry is active; it does
 * not build or rewrite the TOC.
 */

/** Heading levels actually used in the rendered post body. */
function headingLevels(content) {
  const levels = [];
  const re = /<h([1-6])[\s>]/gi;
  let match;
  while ((match = re.exec(content)) !== null) levels.push(Number(match[1]));
  return levels;
}

/**
 * `min_depth: auto` starts at the shallowest heading the post actually uses,
 * so a post written with `#` sections still gets a TOC, while a normal post
 * (starting at `##`) keeps the page title out of it.
 */
hexo.extend.helper.register('toc_html', function (content) {
  const html = String(content || '');
  const levels = headingLevels(html);
  if (!levels.length) return '';

  const cfg = (hexo.theme.config && hexo.theme.config.toc) || {};
  const smallest = Math.min.apply(null, levels);

  let min = (cfg.min_depth === 'auto' || cfg.min_depth == null) ? smallest : Number(cfg.min_depth);
  min = Math.min(Math.max(min, 1), 6);

  const span = Math.max(1, Number(cfg.levels) || 2);
  const max = Math.min(6, min + span - 1);

  return this.toc(html, {
    list_number: false,
    min_depth: min,
    max_depth: max,
    class: 'toc'
  });
});
