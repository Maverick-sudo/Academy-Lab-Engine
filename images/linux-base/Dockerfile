FROM alpine:3.20

# Install core Linux & networking diagnostic tools (no sudo, no root shell needed)
RUN apk add --no-cache \
    bash \
    coreutils \
    iproute2 \
    iputils \
    bind-tools \
    net-tools \
    curl \
    jq \
    python3 \
    nano \
    grep \
    sed \
    gawk \
    procps

# Create unprivileged learner user
RUN adduser -D -s /bin/bash learner && \
    mkdir -p /home/learner/workspace && \
    chown -R learner:learner /home/learner

# Pre-seed a helpful MOTD and clean bash prompt
RUN printf 'export PS1="learner@academy-lab:\\w\\$ "\n' > /home/learner/.bashrc && \
    chown learner:learner /home/learner/.bashrc

USER learner
WORKDIR /home/learner/workspace

# Keep container alive until reaper/teardown stops it
CMD ["sleep", "infinity"]
