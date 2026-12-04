FROM golang:1.27.4-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables iproute2 iputils-ping tcpdump curl ca-certificates systemd dbus gnome-keyring \
    && rm -rf /var/lib/apt/lists/*

# The mounted repository belongs to the host user, so git refuses to read it as root.
ENV GOFLAGS=-buildvcs=false
WORKDIR /src
CMD ["sh", "scripts/verify.sh"]
