import { copyFile } from 'node:fs/promises';
import esbuild from 'esbuild';

const watch = process.argv.includes('--watch');
const ctx = await esbuild.context({
  entryPoints: ['src/obsidian/main.ts'],
  bundle: true,
  format: 'cjs',
  target: 'es2022',
  platform: 'browser',
  external: ['obsidian', 'electron', '@codemirror/*', '@lezer/*'],
  outfile: 'main.js',
  minify: !watch,
  sourcemap: watch ? 'inline' : false,
  logLevel: 'info',
});
const headless = await esbuild.context({
  entryPoints: ['src/headless/main.ts'],
  bundle: true,
  format: 'esm',
  target: 'node22',
  platform: 'node',
  outfile: 'dist/headless.mjs',
  logLevel: 'info',
});
if (watch) await Promise.all([ctx.watch(), headless.watch()]);
else {
  await Promise.all([ctx.rebuild(), headless.rebuild()]);
  await Promise.all([ctx.dispose(), headless.dispose()]);
}
// Obsidian's catalog reads the manifest from the repository root; a vault wants it beside main.js.
await copyFile('../manifest.json', 'manifest.json');
