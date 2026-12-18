import { useTranslation } from 'react-i18next';
import { ChampTexte, ChampNombre } from './Champs';

export default function OngletFiligrane() {
  const { t } = useTranslation();
  const k = (c) => t(`modeleEditeur.filigrane.${c}`);
  return (
    <div className="fl-mod-ruban">
      <section className="fl-mod-groupe">
        <ChampTexte chemin={['identite', 'filigrane', 'texte_brouillon']} libelle={k('texte')} max={40} aide={k('texte_aide')} />
        <ChampNombre chemin={['identite', 'filigrane', 'opacite']} libelle={k('opacite')} min={0} max={1} pas={0.01} defaut={0.12} />
      </section>
      <section className="fl-mod-groupe fl-mod-groupe-texte">
        <span className="fl-mod-libelle">{k('quand')}</span>
        <p>{k('quand_brouillon')}</p>
        <p>{k('quand_finale')}</p>
        <p className="fl-mod-aide">{k('quand_audit')}</p>
      </section>
    </div>
  );
}
