# Build the dashboard and Go binary on the builder platform; the target
# platform is selected only by the final Alpine stage.
FROM --platform=$BUILDPLATFORM node:22-alpine AS dashboard
WORKDIR /build/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build \
    && test -s ../internal/app/assets/app.js \
    && test -s ../internal/app/assets/style.css \
    && test -s ../internal/app/assets/help.css \
    && test -s ../internal/app/assets/help.html \
    && test -s ../internal/app/assets/index.html

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS backend
ARG GOPROXY=https://proxy.golang.org,direct
RUN apk add --no-cache git
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY skills/ skills/
COPY docs/management-api/ docs/management-api/
COPY rules/community/ rules/community/
COPY rules/application-presets/ rules/application-presets/
COPY --from=dashboard /build/internal/app/assets/ internal/app/assets/
# The placeholder page and its stylesheet are for source builds; a release
# image must serve the generated dashboard only, so refuse to build if either
# is still present.
RUN rm -f internal/app/assets/placeholder.html internal/app/assets/placeholder.css \
    && test ! -e internal/app/assets/placeholder.html \
    && test ! -e internal/app/assets/placeholder.css \
    && test -s internal/app/assets/app.js \
    && test -s internal/app/assets/index.html
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOHOSTARCH)}" \
    go build -trimpath -ldflags='-s -w' -o /out/aegis-waf ./cmd/aegis-waf

FROM alpine:3.23
RUN mkdir -p /var/cache/aegis && chmod 0777 /var/cache/aegis && apk add --no-cache ca-certificates && addgroup -g 10001 aegis-waf && adduser -D -u 10001 -G aegis-waf aegis-waf \
    && mkdir -p /config && chown 10001:10001 /config && chmod 0700 /config
COPY --from=backend /out/aegis-waf /usr/local/bin/aegis-waf
COPY third_party_licenses/ /usr/share/licenses/aegis/dependencies/
COPY LICENSE NOTICE.md /usr/share/licenses/aegis/
COPY --from=backend /usr/local/go/LICENSE /usr/share/licenses/aegis/GO-LICENSE
USER 10001:10001
ENV TMPDIR=/tmp
EXPOSE 8080 8443 9090
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s CMD ["/usr/local/bin/aegis-waf", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/aegis-waf"]
