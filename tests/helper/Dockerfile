FROM debian:trixie-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    python3 mtools cpio xz-utils whois apache2-utils openssl openssh-client tzdata >/dev/null && rm -rf /var/lib/apt/lists/*
