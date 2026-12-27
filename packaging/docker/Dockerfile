# syntax=docker/dockerfile:1
FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/mimefence ./cmd/mimefence

FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    postfix \
    ca-certificates \
    python3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/mimefence /usr/local/bin/mimefence
COPY packaging/docker/smoke.sh /usr/local/bin/mimefence-smoke
RUN chmod +x /usr/local/bin/mimefence-smoke
CMD ["/usr/local/bin/mimefence-smoke"]