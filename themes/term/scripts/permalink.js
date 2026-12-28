/* global hexo */
'use strict';

/**
 * Keep post URLs free of whitespace.
 *
 * Posts live in folders under `source/_posts/`, but the permalink uses `:name`
 * (the file name only), so the folder never enters the URL. A file name may
 * still contain spaces; this filter slugifies every URL segment:
 *
 *   /2026/10/20/TSCTF-J 2026/  ->  /2026/10/20/TSCTF-J-2026/
 *
 * Folder names and file names are untouched on disk — only the generated URL
 * changes. The sidebar folder tree reads the source path, not this URL.
 */
hexo.extend.filter.register('post_permalink', function (permalink) {
  if (typeof permalink !== 'string' || !/\s/.test(permalink)) return permalink;
  return permalink
    .split('/')
    .map((segment) => segment.replace(/\s+/g, '-'))
    .join('/');
});
