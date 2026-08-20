# The load runner: vegeta, plus a script that knows this fleet's endpoints and
# rates and grades the result.

FROM golang:1.25.12-alpine AS builder
RUN CGO_ENABLED=0 go install github.com/tsenart/vegeta/v12@v12.12.0

FROM alpine:3.21

RUN apk add --no-cache bash curl jq bc

COPY --from=builder /go/bin/vegeta /usr/local/bin/vegeta
COPY run.sh /app/run.sh
RUN chmod +x /app/run.sh

WORKDIR /app
ENTRYPOINT ["/app/run.sh"]
