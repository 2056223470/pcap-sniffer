import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
var demoDir = dirname(fileURLToPath(import.meta.url));
var analyzerDir = resolve(demoDir, '..');
export default defineConfig({
    plugins: [vue()],
    base: './',
    optimizeDeps: {
        include: ['vis-network/standalone/esm/vis-network.js']
    },
    worker: {
        format: 'es'
    },
    resolve: {
        alias: {
            '@': resolve(demoDir, 'src'),
            'element-plus': resolve(demoDir, 'node_modules/element-plus'),
            '@element-plus/icons-vue': resolve(demoDir, 'node_modules/@element-plus/icons-vue'),
            'vis-network': resolve(analyzerDir, 'node_modules/vis-network')
        }
    },
    build: {
        outDir: resolve(analyzerDir, 'dist'),
        emptyOutDir: true,
        sourcemap: false,
        chunkSizeWarningLimit: 1200,
        rollupOptions: {
            output: {
                manualChunks: {
                    'element-plus': ['element-plus'],
                    'vue-vendor': ['vue']
                }
            }
        }
    },
    server: {
        port: 5173,
        open: true,
        fs: {
            allow: [demoDir, analyzerDir]
        }
    },
    preview: {
        port: 5173
    }
});
