import { readFileSync } from 'node:fs';
import tailwindcss from '@tailwindcss/vite';
import { minify as minifyHtml } from 'html-minifier-terser';
import { defineConfig, type Plugin } from 'vite-plus';

const demoEntry = '<script type="module" src="./main.ts"></script>';
const cssPlaceholder = '<style id="tailwind-css"></style>';

function inlineDemo(): Plugin {
  return {
    name: 'doublesec-inline-demo',
    generateBundle: {
      order: 'post',
      async handler(_options, bundle) {
        const files = Object.values(bundle);
        const entries = files.filter((file) => file.type === 'chunk' && file.isEntry);
        const styles = files.filter(
          (file) => file.type === 'asset' && file.fileName.endsWith('.css'),
        );
        if (entries.length !== 1 || styles.length !== 1 || files.length !== 2) {
          this.error('The standalone demo must produce one JavaScript chunk and one CSS asset.');
        }

        const template = readFileSync(new URL('./demo/index.html', import.meta.url), 'utf8');
        if (!template.includes(demoEntry) || !template.includes(cssPlaceholder)) {
          this.error('The standalone demo entry tag or Tailwind CSS placeholder is missing.');
        }

        const entry = entries[0];
        const style = styles[0];
        if (entry?.type !== 'chunk' || style?.type !== 'asset') {
          this.error('Could not locate standalone JavaScript and CSS assets.');
        }
        const script = entry.code.replace(/<\/script/gi, '<\\/script');
        const css =
          typeof style.source === 'string' ? style.source : new TextDecoder().decode(style.source);
        delete bundle[entry.fileName];
        delete bundle[style.fileName];
        const html = template
          .replace(cssPlaceholder, () => `<style>${css}</style>`)
          .replace(demoEntry, () => `<script>${script}</script>`);
        const minifiedHtml = await minifyHtml(html, {
          collapseWhitespace: true,
          removeComments: true,
          removeRedundantAttributes: true,
          removeAttributeQuotes: true,
          collapseBooleanAttributes: true,
          minifyCSS: { level: { 1: { specialComments: 0 } } },
          minifyJS: { format: { comments: false } },
        });
        this.emitFile({
          type: 'asset',
          fileName: 'demo.html',
          source: minifiedHtml,
        });
      },
    },
  };
}

function nobleLicenses() {
  return ['@noble/ciphers/aes.js', '@noble/hashes/sha2.js']
    .map((entry) => {
      const license = readFileSync(new URL('LICENSE', import.meta.resolve(entry)), 'utf8');
      return `/*!\n${license.trim()}\n*/`;
    })
    .join('\n');
}

export default defineConfig(({ command, mode }) => {
  const demo = mode === 'standalone-demo';
  return {
    pack: {
      entry: ['src/index.ts'],
      format: 'esm',
      platform: 'neutral',
      deps: { neverBundle: ['node:crypto'] },
      dts: true,
      fixedExtension: false,
    },
    build: {
      target: 'es2022',
      emptyOutDir: false,
      minify: true,
      lib: {
        entry: demo ? 'demo/main.ts' : 'src/index.ts',
        formats: ['iife'],
        name: 'DoubleSec',
        fileName: () => 'doublesec.js',
      },
      rolldownOptions: { output: demo ? {} : { postBanner: nobleLicenses } },
    },
    plugins: [tailwindcss(), ...(command === 'build' && demo ? [inlineDemo()] : [])],
    lint: {
      ignorePatterns: ['bin/**', 'dist/**', 'coverage/**'],
      options: { typeAware: true, typeCheck: true },
    },
    test: {
      environment: 'node',
      coverage: {
        include: ['src/**/*.ts', 'demo/**/*.ts'],
      },
    },
    fmt: {
      ignorePatterns: ['bin/**', 'dist/**', 'coverage/**'],
      singleQuote: true,
      printWidth: 100,
    },
  };
});
