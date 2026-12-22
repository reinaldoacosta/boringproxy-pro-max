FROM golang:1.26-alpine as builder
LABEL boringproxy=builder

ARG VERSION
ARG GOOS="linux"
ARG GOARCH="amd64"
ARG BRANCH="master"
ARG REPO="https://github.com/boringproxy/boringproxy.git"
ARG ORIGIN='local'

WORKDIR /build

RUN apk add git

RUN if [[ "ORIGIN" == 'remote' ]] ; then git clone --depth 1 --branch "${BRANCH}" ${REPO}; fi

COPY go.* ./
RUN go mod download
COPY . .

RUN CGO_ENABLED=0 GOOS=${GOOS} GOARCH=${GOARCH} \
	go build -ldflags "-X main.Version=${VERSION}" \
	-o boringproxy .

FROM scratch
EXPOSE 80/tcp 443/tcp 443/udp
WORKDIR /storage

COPY --from=builder /build/boringproxy /

ENTRYPOINT ["/boringproxy"]
CMD ["version"]