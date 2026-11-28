/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const apiTarget = process.env.TRUSTFEED_API_TARGET || 'http://127.0.0.1:8010';
const apiProxy = {
  '/api': { target: apiTarget, changeOrigin: true },
  '/health': { target: apiTarget, changeOrigin: true },
};

// Route local and preview requests through the API so browser hostname/CORS
// differences don't prevent the dashboard from reaching the backend.
// The same headers as the API (backend/api/app/main.py). The policy is report-only until it is tuned.
const securityHeaders = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Content-Security-Policy-Report-Only': "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
};

export default defineConfig({
  plugins: [react()],
  server: { port: 5183, strictPort: true, proxy: apiProxy, headers: securityHeaders },
  preview: { port: 5183, strictPort: true, proxy: apiProxy, headers: securityHeaders },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.{ts,tsx}'],
  },
});
