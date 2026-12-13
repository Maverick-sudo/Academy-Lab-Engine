FROM alpine:3.20

# Stage 4B Multi-Node Networking Image (FRRouting + Linux networking tools)
# Runs inside isolated --internal Docker networks with --cap-drop=ALL
# plus minimal --cap-add=NET_ADMIN --cap-add=NET_RAW (no SYS_ADMIN, no privileged).
RUN apk add --no-cache \
    bash \
    coreutils \
    frr \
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

# Seed read-only template directory copied into writable tmpfs /etc/frr at startup
RUN mkdir -p /usr/share/academy-frr /home/learner/workspace && \
    printf 'zebra=yes\nospfd=yes\nbgpd=yes\nstaticd=yes\nvtysh_enable=yes\n' > /usr/share/academy-frr/daemons && \
    printf 'frr defaults traditional\nhostname academy-router\nservice integrated-vtysh-config\n!\nline vty\n!\n' > /usr/share/academy-frr/frr.conf && \
    printf 'service integrated-vtysh-config\n' > /usr/share/academy-frr/vtysh.conf && \
    printf 'export PS1="\\u@\\h:\\w\\$ "\n' > /root/.bashrc

RUN addgroup root frrvty && mkdir -p /usr/local/sbin /lib/frr /var/lib/frr && ln -sf /usr/lib/frr/zebra /usr/lib/frr/ospfd /usr/lib/frr/bgpd /usr/lib/frr/staticd /usr/local/sbin/
ENV PATH="/usr/lib/frr:${PATH}"
WORKDIR /home/learner/workspace

# Keep container alive; FRR daemons are started selectively by topology setupCommands on router nodes
CMD ["sleep", "infinity"]
