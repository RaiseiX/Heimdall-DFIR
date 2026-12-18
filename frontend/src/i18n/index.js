import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import fr from './fr.json';
import en from './en.json';
import inboxFr from './inbox.fr.json';
import inboxEn from './inbox.en.json';
import modelesFr from './modeles.fr.json';
import modelesEn from './modeles.en.json';
import mentionsFr from './mentions.fr.json';
import mentionsEn from './mentions.en.json';

function getInitialLanguage() {
  try {
    const raw = localStorage.getItem('heimdall_preferences');
    if (raw) {
      const p = JSON.parse(raw);
      if (p.language === 'en' || p.language === 'fr') return p.language;
    }
  } catch {}
  return 'fr';
}

i18n
  .use(initReactI18next)
  .init({
    resources: {
      fr: { translation: { ...fr, ...inboxFr, ...modelesFr, ...mentionsFr } },
      en: { translation: { ...en, ...inboxEn, ...modelesEn, ...mentionsEn } },
    },
    lng: getInitialLanguage(),
    fallbackLng: 'fr',
    interpolation: { escapeValue: false },
  });

export default i18n;
