import { ErreurModeleStore } from '../reportTemplatesStore';

export type CodeDocx =
  | 'docx_invalide' | 'docx_macros' | 'docx_dtd' | 'docx_chemin' | 'docx_trop_entrees' | 'docx_decompression' | 'docx_trop_gros';

export class ErreurDocx extends ErreurModeleStore {
  constructor(code: CodeDocx, message: string, status = code === 'docx_trop_gros' ? 413 : 400, details?: unknown) {
    super(status, code, message, details);
  }
}

export const invalide = (message = 'Fichier .docx illisible') => new ErreurDocx('docx_invalide', message);
