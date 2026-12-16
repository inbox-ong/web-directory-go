FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
ARG TARGETARCH
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=builder /out/server /app/server
USER 65532:65532
EXPOSE 9262
ENTRYPOINT ["/app/server"]
