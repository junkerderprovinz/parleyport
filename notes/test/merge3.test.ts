import { describe, expect, it } from 'vitest';
import { merge3 } from '../src/sync/merge3';

const base = '# Plan\n\nEinkaufen\nPutzen\nKochen\n';

describe('three-way merge of a note', () => {
  it('takes edits to different lines from both sides', () => {
    const a = '# Plan\n\nEinkaufen gehen\nPutzen\nKochen\n';
    const b = '# Plan\n\nEinkaufen\nPutzen\nKochen am Abend\n';
    expect(merge3(base, a, b)).toBe('# Plan\n\nEinkaufen gehen\nPutzen\nKochen am Abend\n');
  });

  it('gives the same result whichever side comes first', () => {
    const a = '# Plan\nNeu oben\n\nEinkaufen\nPutzen\nKochen\n';
    const b = '# Plan\n\nEinkaufen\nPutzen\nKochen\nNeu unten\n';
    expect(merge3(base, a, b)).toBe(merge3(base, b, a));
    expect(merge3(base, a, b)).toBe('# Plan\nNeu oben\n\nEinkaufen\nPutzen\nKochen\nNeu unten\n');
  });

  it('gives up when both sides change the same line differently', () => {
    expect(merge3(base, base.replace('Putzen', 'Staubsaugen'), base.replace('Putzen', 'Wischen'))).toBeNull();
  });

  it('takes edits to neighbouring lines from both sides', () => {
    expect(merge3(base, base.replace('Putzen', 'Wischen'), base.replace('Kochen', 'Backen'))).toBe('# Plan\n\nEinkaufen\nWischen\nBacken\n');
  });

  it('gives up when both sides add lines at the same place', () => {
    expect(merge3(base, base.replace('Putzen\n', 'Putzen\nA\n'), base.replace('Putzen\n', 'Putzen\nB\n'))).toBeNull();
  });

  it('gives up when one side adds a line right next to a line the other changed', () => {
    expect(merge3(base, base.replace('Putzen\n', 'Putzen\nA\n'), base.replace('Kochen', 'Backen'))).toBeNull();
  });

  it('takes the same edit made on both sides once', () => {
    const both = base.replace('Kochen', 'Backen');
    expect(merge3(base, both, both)).toBe(both);
  });

  it('keeps one side that changed nothing out of the way', () => {
    const a = base.replace('Einkaufen', 'Markt');
    expect(merge3(base, a, base)).toBe(a);
    expect(merge3(base, base, a)).toBe(a);
  });

  it('merges deletions on one side with edits on the other', () => {
    const a = base.replace('Einkaufen\n', '');
    const b = base.replace('Kochen', 'Backen');
    expect(merge3(base, a, b)).toBe('# Plan\n\nPutzen\nBacken\n');
  });

  it('keeps a last line without a line break', () => {
    const noBreak = 'eins\nzwei\ndrei';
    expect(merge3(noBreak, 'EINS\nzwei\ndrei', 'eins\nzwei\nDREI')).toBe('EINS\nzwei\nDREI');
  });

  it('keeps Windows line breaks', () => {
    const crlf = 'eins\r\nzwei\r\ndrei\r\n';
    expect(merge3(crlf, 'EINS\r\nzwei\r\ndrei\r\n', 'eins\r\nzwei\r\nDREI\r\n')).toBe('EINS\r\nzwei\r\nDREI\r\n');
  });
});
