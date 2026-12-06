import qrcode from 'qrcode-generator';

/** The clear margin a scanner needs around a code, in modules. */
const QUIET = 4;

/**
 * qrPath draws value as one SVG path, a rectangle per run of dark modules, with
 * the quiet zone included in extent.
 */
export function qrPath(value: string): { path: string; extent: number } {
  // Type 0 picks the smallest version that fits. Level M suits a screen, where
  // the code is never smudged or folded.
  const qr = qrcode(0, 'M');
  qr.addData(value);
  qr.make();
  const count = qr.getModuleCount();
  const parts: string[] = [];
  for (let row = 0; row < count; row++) {
    let start = -1;
    for (let col = 0; col <= count; col++) {
      const dark = col < count && qr.isDark(row, col);
      if (dark && start < 0) {
        start = col;
      } else if (!dark && start >= 0) {
        parts.push(`M${start + QUIET} ${row + QUIET}h${col - start}v1h-${col - start}z`);
        start = -1;
      }
    }
  }
  return { path: parts.join(''), extent: count + QUIET * 2 };
}
