FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ares ./cmd/ares

FROM scratch
COPY --from=build /out/ares /ares
ENTRYPOINT ["/ares"]
