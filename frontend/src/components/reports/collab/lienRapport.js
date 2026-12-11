import Link from '@tiptap/extension-link';
import { lienSur } from '../../../utils/safeUrl.js';

const REL = 'noopener noreferrer nofollow';

const sur = (href) => typeof href === 'string' && lienSur(href) !== null;

export const LienRapport = Link.extend({
  inclusive: false,
  addOptions() {
    return {
      ...this.parent?.(),
      autolink: false,
      openOnClick: false,
      linkOnPaste: false,
      protocols: [],
      HTMLAttributes: { rel: REL },
      isAllowedUri: (href) => sur(href),
    };
  },
  addAttributes() {
    return {
      href: { default: null, parseHTML: (element) => element.getAttribute('href') },
    };
  },
  renderHTML({ HTMLAttributes }) {
    const { href } = HTMLAttributes;
    const attributs = { ...this.options.HTMLAttributes, rel: REL };
    delete attributs.target;
    delete attributs.class;
    delete attributs.title;
    if (this.options.isAllowedUri(href, {}) && sur(href)) {
      const propre = lienSur(href);
      attributs.href = propre;
      if (/^https?:/i.test(propre)) attributs.target = '_blank';
    }
    return ['a', attributs, 0];
  },
});

export default LienRapport;
