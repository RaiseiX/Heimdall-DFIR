SET lock_timeout = '5s';

ALTER TABLE report_update_log DROP CONSTRAINT IF EXISTS report_update_log_nature_check;
ALTER TABLE report_update_log ADD CONSTRAINT report_update_log_nature_check
  CHECK (nature IN ('ecriture','suppression','collage','mise_en_forme','validation_ia','marque_ia','mixte','remplissage_ia','restauration','relecture'));
