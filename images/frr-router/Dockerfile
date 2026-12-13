FROM alpine:3.20

# Stage 4B Multi-Node Networking Image (BIRD 2 + Linux networking tools)
# Runs inside isolated --internal Docker networks with --cap-drop=ALL
# plus minimal --cap-add=NET_ADMIN --cap-add=NET_RAW ONLY (CapEff=0000000000003000, zero CAP_SYS_ADMIN).
RUN apk add --no-cache \
    bash \
    coreutils \
    bird \
    iproute2 \
    iputils \
    bind-tools \
    net-tools \
    tcpdump \
    curl \
    jq \
    python3 \
    nano \
    grep \
    sed \
    gawk \
    procps

# Seed read-only template directory copied into writable tmpfs /etc/bird at startup
RUN mkdir -p /usr/share/academy-bird /etc/bird /var/run/bird /home/learner/workspace && \
    printf 'log syslog all;\nprotocol device {\n    scan time 10;\n}\nprotocol kernel {\n    ipv4 { export all; };\n}\n' > /usr/share/academy-bird/bird.conf && \
    printf 'export PS1="\\u@\\h:\\w\\$ "\n' > /root/.bashrc

WORKDIR /home/learner/workspace

# Keep container alive; BIRD is started selectively by topology setupCommands on router nodes
CMD ["sleep", "infinity"]
