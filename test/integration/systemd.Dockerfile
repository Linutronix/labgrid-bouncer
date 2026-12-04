# An exporter host with systemd as init, for TestSystemd: the host
# image of TestSetup (stock openssh-server, test CA, accounts) plus
# systemd, logind and pam_systemd. It runs PRIVILEGED with systemd as
# PID 1: build and start it only inside a disposable virtual machine.
ARG BASE=lb-it-host:debian-13
FROM ${BASE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus dbus-user-session libpam-systemd psmisc tmux \
 && rm -rf /var/lib/apt/lists/*
# Nothing that talks to consoles, terminals or devices: a privileged
# container sees those of the machine underneath.
RUN for u in getty@.service serial-getty@.service console-getty.service \
      container-getty@.service getty.target systemd-udevd.service \
      systemd-udev-trigger.service systemd-udevd-control.socket \
      systemd-udevd-kernel.socket systemd-modules-load.service \
      systemd-firstboot.service; do \
      ln -sf /dev/null /etc/systemd/system/$u; \
    done \
 && sed -i 's/^session\s\+optional\s\+pam_loginuid.so/session required pam_loginuid.so/' /etc/pam.d/sshd
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
