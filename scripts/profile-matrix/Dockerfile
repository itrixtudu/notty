# Disposable test host. Project package commands run in its nested Docker.
FROM ubuntu:24.04
ARG SNAPSHOT
ENV container=docker DEBIAN_FRONTEND=noninteractive
COPY qemu-test.json /opt/qemu-test.json
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates
RUN test -n "$SNAPSHOT" \
    && rm -f /etc/apt/sources.list /etc/apt/sources.list.d/ubuntu.sources \
    && printf 'deb [check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/%s/ noble main universe\ndeb [check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/%s/ noble-updates main universe\ndeb [check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/%s/ noble-security main universe\n' "$SNAPSHOT" "$SNAPSHOT" "$SNAPSHOT" > /etc/apt/sources.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends --allow-downgrades \
      ca-certificates python3 systemd systemd-sysv dbus sudo openssh-client \
      iptables ipset conntrack dnsmasq-base util-linux \
    && python3 -c 'import json,subprocess; p=json.load(open("/opt/qemu-test.json"))["guest"]["packages"]; subprocess.run(["apt-get","install","-y","--allow-downgrades","--no-install-recommends",*[k+"="+v for k,v in p.items()]],check=True)' \
    && useradd --create-home --shell /bin/bash --uid 1100 noshqemu \
    && usermod -aG docker noshqemu \
    && printf 'noshqemu ALL=(ALL) NOPASSWD: ALL\n' > /etc/sudoers.d/nosh-matrix \
    && chmod 0440 /etc/sudoers.d/nosh-matrix \
    && systemctl enable docker \
    && mkdir -p /etc/nosh-profile-matrix \
    && touch /etc/nosh-profile-matrix/disposable \
    && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
