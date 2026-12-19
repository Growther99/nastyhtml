// Adapter: sanitize-html (default configuration).
import sanitizeHtml from 'sanitize-html';
import { versionOf } from './shared.js';

export default {
  name: 'sanitize-html',
  runtime: `sanitize-html@${versionOf('sanitize-html')} (default config)`,
  sanitize: (html) => sanitizeHtml(html),
};
