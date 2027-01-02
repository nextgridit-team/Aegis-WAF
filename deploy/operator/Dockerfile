# The Aegis WAF Operator image. Build from the repository root so the image
# carries the Helm chart from deploy/helm/aegis-waf:
#
#   docker build -f deploy/operator/Dockerfile -t aegis-waf-operator .
#
# That folder is the one description of the installation. The Operator keeps no
# copy of the chart, so the chart and the Operator cannot drift apart.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG GOPROXY=https://proxy.golang.org,direct
WORKDIR /build
COPY deploy/operator/go.mod deploy/operator/go.sum ./
RUN go mod download
COPY deploy/operator/ ./
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="${TARGETOS:-linux}" GOARCH="${TARGETARCH:-$(go env GOHOSTARCH)}" \
    go build -trimpath -ldflags='-s -w' -o /out/operator .

FROM alpine:3.23
# Take the patched packages from the Alpine repositories: the image scan fails
# on fixable high vulnerabilities in the base image's busybox and openssl.
RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates \
    && addgroup -g 10001 aegis-waf && adduser -D -u 10001 -G aegis-waf aegis-waf \
    && mkdir -p /opt/aegis-waf/chart
COPY --from=build /out/operator /usr/local/bin/aegis-waf-operator
COPY deploy/helm/aegis-waf/ /opt/aegis-waf/chart/
COPY LICENSE NOTICE.md /usr/share/licenses/aegis/
COPY --from=build /usr/local/go/LICENSE /usr/share/licenses/aegis/GO-LICENSE
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/aegis-waf-operator"]
