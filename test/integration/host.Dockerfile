# An exporter host as a distribution ships it, for TestSetup: the
# distribution's openssh-server with its stock configuration, plus a
# test certificate authority in TrustedUserCAKeys and a few accounts.
# No init: the test starts sshd and "labgrid-bouncer serve" itself.
ARG BASE=debian:12
FROM ${BASE}
# UBUNTU_MIRROR (optional) replaces the Ubuntu archive in the sources.
ARG UBUNTU_MIRROR=
RUN if [ -n "$UBUNTU_MIRROR" ]; then \
      for f in /etc/apt/sources.list /etc/apt/sources.list.d/*; do \
        if [ -f "$f" ]; then sed -i -e "s|http://archive.ubuntu.com/ubuntu/\?|$UBUNTU_MIRROR|" \
          -e "s|http://security.ubuntu.com/ubuntu/\?|$UBUNTU_MIRROR|" "$f"; fi; \
      done; \
    fi
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server openssh-client procps socat util-linux passwd \
 && rm -rf /var/lib/apt/lists/*
# pam_loginuid needs CAP_AUDIT_CONTROL, which a container lacks.
RUN sed -i 's/^session\s\+required\s\+pam_loginuid.so/session optional pam_loginuid.so/' /etc/pam.d/sshd \
 && mkdir -p /run/sshd && ssh-keygen -A
# The client identities live in /keys, outside the trees the test
# compares. NAME:principals; an empty list makes a certificate
# without principals, "-" a plain key.
RUN set -e; mkdir -m 700 /keys; cd /keys; \
    ssh-keygen -q -t ed25519 -N '' -C test-ca -f ca; \
    for spec in alice:alice alicebob:alice,bob nopr: root:root admin:admin \
                ops:ops ops2:ops2 ops3:ops3 alicelab:alice,lab boblab:bob,lab \
                carol:- unknown:-; do \
      name=${spec%%:*}; pr=${spec#*:}; \
      ssh-keygen -q -t ed25519 -N '' -C "$name" -f "$name"; \
      case "$pr" in \
        -) ;; \
        '') ssh-keygen -q -s ca -I "id-$name" -V -5m:+52w "$name.pub" ;; \
        *) ssh-keygen -q -s ca -I "id-$name" -n "$pr" -V -5m:+52w "$name.pub" ;; \
      esac; \
    done; \
    install -m 644 ca.pub /etc/ssh/user_ca.pub; \
    printf '\nTrustedUserCAKeys /etc/ssh/user_ca.pub\n' >>/etc/ssh/sshd_config; \
    for u in alice bob admin labgrid; do useradd -m -s /bin/sh "$u"; usermod -p '*' "$u"; done; \
    install -d -m 700 -o alice -g alice /home/alice/.ssh; \
    install -m 600 -o alice -g alice carol.pub /home/alice/.ssh/authorized_keys
CMD ["sleep", "infinity"]
