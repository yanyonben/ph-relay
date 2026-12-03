FROM node:22-alpine
WORKDIR /app
COPY ph_relay_gitee.js ./
ENV NODE_ENV=production
ENV PORT=8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD wget -qO- http://127.0.0.1:$PORT/health || exit 1
CMD ["node", "ph_relay_gitee.js"]
