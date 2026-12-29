# Self-hosted VM Studio Web UI for local and remote compute hosts.
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# build.sh builds remote workers first and embeds them in the controller binary.
RUN ./build.sh /out/vm-studio

FROM debian:bookworm-slim
RUN apt-get update \
  && apt-get install -y --no-install-recommends openssh-client ca-certificates curl \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --system --uid 10001 --user-group --home-dir /data/home --shell /usr/sbin/nologin vm-studio \
  && mkdir -p /data/home \
  && chown -R vm-studio:vm-studio /data \
  && chmod 0700 /data /data/home
COPY --from=build /out/vm-studio /usr/local/bin/vm-studio
ENV VM_STUDIO_HOME=/data
USER vm-studio
WORKDIR /data
VOLUME /data
EXPOSE 7742
CMD ["vm-studio", "serve", "--listen", "0.0.0.0:7742", "--locked-without-sign-in"]
