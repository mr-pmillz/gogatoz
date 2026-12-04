# Multi-stage Dockerfile for GoGatoZ
# Build stage
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:0a5f7fe796599ff487605987432e7619ae45beeb2fba4c2ce0b907879932aebf AS builder
ARG TARGETOS
ARG TARGETARCH
ARG GITLEAKS_VERSION=v8.30.1
WORKDIR /src
RUN apk add --no-cache git ca-certificates && update-ca-certificates
# Cache deps
COPY go.mod go.sum ./
RUN go mod download
# Copy source
COPY . .
# Build static binaries
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -ldflags="-s -w" -o /out/gogatoz ./main.go
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOPATH=/out/gopath go install github.com/zricethezav/gitleaks/v8@${GITLEAKS_VERSION}
RUN mkdir -p /out/tools && if [ -x /out/gopath/bin/gitleaks ]; then cp /out/gopath/bin/gitleaks /out/tools/gitleaks; else cp /out/gopath/bin/${TARGETOS}_${TARGETARCH}/gitleaks /out/tools/gitleaks; fi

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
FROM alpine:3.24@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
ARG TARGETOS
ARG TARGETARCH
RUN apk add --no-cache git openssl ca-certificates curl && \
    adduser -D -u 10001 gogatoz && \
    mkdir -p /home/gogatoz /work && chown -R 10001:10001 /home/gogatoz /work
ENV HOME=/home/gogatoz
COPY --from=builder /out/gogatoz /usr/local/bin/gogatoz
COPY --from=builder /out/tools/gitleaks /usr/local/bin/gitleaks
COPY --from=trufflehog /out/trufflehog /usr/local/bin/trufflehog
USER 10001
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/gogatoz"]
