SET lock_timeout = '5s';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'report_commentaires'::regclass AND conname = 'report_commentaires_id_case_unique'
  ) THEN
    ALTER TABLE report_commentaires ADD CONSTRAINT report_commentaires_id_case_unique UNIQUE (id, case_id);
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'report_commentaire_evenements'::regclass AND conname = 'report_commentaire_evenements_commentaire_case_fk'
  ) THEN
    ALTER TABLE report_commentaire_evenements
      ADD CONSTRAINT report_commentaire_evenements_commentaire_case_fk
      FOREIGN KEY (commentaire_id, case_id) REFERENCES report_commentaires (id, case_id) ON DELETE CASCADE NOT VALID;
  END IF;
END $$;

ALTER TABLE report_commentaire_evenements VALIDATE CONSTRAINT report_commentaire_evenements_commentaire_case_fk;
