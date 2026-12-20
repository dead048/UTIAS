export default {
  server: {
    proxy: {
      "/api": "http://127.0.0.1:3100",
      "/health": "http://127.0.0.1:3100",
    },
  },
  build: { chunkSizeWarningLimit: 1400 },
};
