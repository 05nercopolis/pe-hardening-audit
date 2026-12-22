// Shared shapes between specimen.ts (bytes), Workbench.tsx (tool) and Docs.tsx (reference).
import type { PeFormat } from './engine';

/** Everything the workbench can change about a synthetic PE before its bytes are rebuilt. */
export interface SpecimenConfig {
  format: PeFormat;
  is_dll: boolean;
  dll_characteristics: number;
  sections: { name: string; characteristics: number }[];
  imports: { dll: string; functions: string[] }[];
  /** `null` guard_flags omits the field, like a Load Config that is too short to hold it. */
  load_config: { guard_flags: number | null; se_handler_count: number | null } | null;
  manifest: { level: 'asInvoker' | 'highestAvailable' | 'requireAdministrator'; ui_access: boolean } | null;
  authenticode: boolean;
}

export interface Specimen {
  id: string;
  /** File name passed to the auditor as its target. */
  file: string;
  label: string;
  config: SpecimenConfig;
}

/** A byte range worth pointing at. `part` is the reference numeral used on the drawing and the hex sheet. */
export interface Field {
  part: number;
  label: string;
  offset: number;
  length: number;
}

export interface ByteRange {
  offset: number;
  length: number;
  /** Index of the finding this range was picked from; several findings can share the same bytes. */
  finding?: number;
}
