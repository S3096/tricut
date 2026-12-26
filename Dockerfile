# Multi-stage minimal scratch container (~10 MB, non-root UID 65532, zero shell/OS CVEs)
FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=1.1.0
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w -X github.com/S3096/tricut/internal/version.Version=${VERSION}" \
    -o /out/tricut ./cmd/tricut

FROM scratch
LABEL org.opencontainers.image.title="tricut" \
      org.opencontainers.image.description="Zero-dependency AI Agent, MCP, LLM Gateway & A2A Security Auditor" \
      org.opencontainers.image.source="https://github.com/S3096/tricut" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.modelcontextprotocol.server.name="io.github.S3096/tricut"
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/tricut /tricut
USER 65532:65532
ENTRYPOINT ["/tricut"]
CMD ["mcp-server"]
