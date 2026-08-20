FROM golang:1.25.12-alpine AS builder
WORKDIR /app
COPY go.mod go.sum ./
COPY vulncollector/go.mod vulncollector/go.sum ./vulncollector/
RUN cd vulncollector && go mod download
COPY vulncore ./vulncore
COPY vulnprofiler ./vulnprofiler
COPY vulnmatch ./vulnmatch
COPY vulncollector ./vulncollector
RUN cd vulncollector && CGO_ENABLED=0 go build -ldflags="-s -w" -o /app/vulncollector ./cmd/vulncollector

FROM scratch
WORKDIR /app

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

COPY --from=builder /app/vulncollector .

USER 65534:65534

EXPOSE 9090
ENTRYPOINT ["/app/vulncollector"]
