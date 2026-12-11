# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
      -o /out/mailinb ./cmd/mailinb \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mailinb /usr/local/bin/mailinb
# Owned by the nonroot user so a fresh named volume mounted here is writable.
COPY --from=build --chown=65532:65532 /out/data /data
ENV MAILINB_DATA_DIR=/data \
    MAILINB_HTTP_ADDR=:8025 \
    MAILINB_SMTP_ADDR=:2525
EXPOSE 2525 8025
VOLUME ["/data"]
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/usr/local/bin/mailinb", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/mailinb"]
CMD ["serve"]
