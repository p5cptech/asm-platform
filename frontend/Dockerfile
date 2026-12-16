FROM node:22-alpine AS build
WORKDIR /web
COPY package*.json ./
RUN npm install
COPY . .
# The deployment may keep adr-logo.png in the frontend root; publish it as a static asset when present.
RUN mkdir -p public && if [ -f adr-logo.png ]; then cp adr-logo.png public/adr-logo.png; fi
ARG VITE_API_BASE=
ENV VITE_API_BASE=$VITE_API_BASE
RUN npm run build

FROM nginx:1.27-alpine
COPY --from=build /web/dist /usr/share/nginx/html
COPY nginx-spa.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
