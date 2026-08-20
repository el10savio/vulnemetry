FROM golang:1.25.12-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
COPY vulncore ./vulncore
COPY vulnprofiler ./vulnprofiler
COPY e2e/fixtures ./e2e/fixtures

WORKDIR /src/e2e/fixtures
RUN go mod download

RUN CGO_ENABLED=0 go build -buildvcs=false -ldflags="-s -w" -o /out/checkout  ./checkout  && \
    CGO_ENABLED=0 go build -buildvcs=false -ldflags="-s -w" -o /out/cart      ./cart      && \
    CGO_ENABLED=0 go build -buildvcs=false -ldflags="-s -w" -o /out/reporting ./reporting

FROM scratch
WORKDIR /app

ARG SERVICE
COPY --from=builder /out/${SERVICE} ./service

USER 65534:65534

EXPOSE 8080
ENTRYPOINT ["/app/service"]
