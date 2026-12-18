export function libelleRepere(k) {
  return (nature, confiance) => {
    if (!nature) return '';
    const base = k(`repere_${nature}`);
    if (!confiance || nature === 'constat') return base;
    return `${base} · ${k(`repere_confiance_${confiance}`)}`;
  };
}
