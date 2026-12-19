// Adapter: DOMPurify (default configuration) on a jsdom window.
import createDOMPurify from 'dompurify';
import { JSDOM } from 'jsdom';
import { versionOf } from './shared.js';

const window = new JSDOM('').window;
const purifier = createDOMPurify(window);

export default {
  name: 'dompurify',
  runtime: `dompurify@${versionOf('dompurify')} (default config, jsdom@${versionOf('jsdom')})`,
  sanitize: (html) => purifier.sanitize(html),
};
