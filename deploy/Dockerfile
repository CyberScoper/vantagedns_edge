FROM golang:1.23-alpine AS build

WORKDIR /src

# Cache модули отдельно от исходников
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Static binary, без CGO — деплоится одним файлом, без libc-deps
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w -X main.version=$(git describe --tags --always 2>/dev/null || echo dev)" \
    -o /vdns-edge ./cmd/vdns-edge

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S vdns && adduser -S -G vdns vdns

COPY --from=build /vdns-edge /usr/local/bin/vdns-edge

USER vdns

# Documenting; реальные порты определяются в config.yaml
EXPOSE 443/tcp 853/tcp 853/udp 53/udp 53/tcp 9100/tcp

ENTRYPOINT ["/usr/local/bin/vdns-edge"]
CMD ["--config", "/etc/vdns-edge/config.yaml"]
