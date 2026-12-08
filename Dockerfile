# Multi-stage Dockerfile for GoGatoZ
# Build stage
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS builder
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
RUN apk add --no-cache git ca-certificates && update-ca-certificates
# Cache deps
COPY go.mod go.sum ./
RUN go mod download
# Copy source
COPY . .
# Build static binaries
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w" -o /out/gogatoz ./main.go

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS betterleaks
ARG TARGETOS
ARG TARGETARCH
ARG BETTERLEAKS_VERSION=v2.0.0-rc.16
RUN apk add --no-cache git ca-certificates
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOPATH=/out/gopath go install -trimpath \
    -ldflags="-s -w -X github.com/betterleaks/betterleaks/v2/version.Version=${BETTERLEAKS_VERSION}" \
    github.com/betterleaks/betterleaks/v2@${BETTERLEAKS_VERSION}
RUN mkdir -p /out/tools && if [ -x /out/gopath/bin/betterleaks ]; then cp /out/gopath/bin/betterleaks /out/tools/; else cp /out/gopath/bin/${TARGETOS}_${TARGETARCH}/betterleaks /out/tools/; fi

FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS trufflehog
ARG TARGETOS
ARG TARGETARCH
ARG TRUFFLEHOG_COMMIT=4ef51f69ca6347aaa76a5e64a87eac9c0c909f71
RUN apk add --no-cache git ca-certificates
RUN git init /src/trufflehog && \
    git -C /src/trufflehog remote add origin https://github.com/trufflesecurity/trufflehog.git && \
    git -C /src/trufflehog fetch --depth 1 origin "$TRUFFLEHOG_COMMIT" && \
    git -C /src/trufflehog checkout --detach FETCH_HEAD && \
    test "$(git -C /src/trufflehog rev-parse HEAD)" = "$TRUFFLEHOG_COMMIT"
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go -C /src/trufflehog build -trimpath -ldflags="-s -w" -o /out/trufflehog .

# Runtime stage
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
ARG TARGETOS
ARG TARGETARCH
RUN apk add --no-cache git openssl ca-certificates curl && \
    adduser -D -u 10001 gogatoz && \
    mkdir -p /home/gogatoz /work && chown -R 10001:10001 /home/gogatoz /work
ENV HOME=/home/gogatoz
COPY --from=builder /out/gogatoz /usr/local/bin/gogatoz
COPY --from=betterleaks /out/tools/betterleaks /usr/local/bin/betterleaks
COPY --from=trufflehog /out/trufflehog /usr/local/bin/trufflehog
USER 10001
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/gogatoz"]
