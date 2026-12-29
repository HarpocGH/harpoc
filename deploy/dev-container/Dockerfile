ARG GIT_VERSION=2.56.1
ARG GIT_SHA256=f0b0bf89264b9bd2e1c640363e7529643989da76281600473c50745cd34a607f
ARG OPENSSH_VERSION=10.6p2
ARG OPENSSH_SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b

FROM node:24-bookworm AS git-build
ARG GIT_VERSION
ARG GIT_SHA256
RUN set -eu; mkdir /build; cd /build; \
  curl -fsSLO "https://mirrors.edge.kernel.org/pub/software/scm/git/git-$GIT_VERSION.tar.xz"; \
  printf '%s  %s\n' "$GIT_SHA256" "git-$GIT_VERSION.tar.xz" | sha256sum -c -; \
  tar xf "git-$GIT_VERSION.tar.xz"; \
  make -C "git-$GIT_VERSION" -j"$(nproc)" prefix=/usr/local DESTDIR=/out \
    NO_GETTEXT=1 NO_TCLTK=1 NO_PERL=1 NO_PYTHON=1 NO_EXPAT=1 NO_RUST=1 install >make.log 2>&1 \
    || { tail -40 make.log; exit 1; }

FROM node:24-bookworm AS openssh-build
ARG OPENSSH_VERSION
ARG OPENSSH_SHA256
RUN set -eu; mkdir /build; cd /build; \
  curl -fsSLO "https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-$OPENSSH_VERSION.tar.gz"; \
  printf '%s  %s\n' "$OPENSSH_SHA256" "openssh-$OPENSSH_VERSION.tar.gz" | sha256sum -c -; \
  tar xf "openssh-$OPENSSH_VERSION.tar.gz"; \
  cd "openssh-$OPENSSH_VERSION"; \
  { ./configure --prefix="/opt/openssh-$OPENSSH_VERSION" \
    && make -j"$(nproc)" \
    && make DESTDIR=/out install-nokeys \
    && rm "/out/opt/openssh-$OPENSSH_VERSION/libexec/ssh-keysign"; } >make.log 2>&1 \
    || { tail -40 make.log; exit 1; }

FROM node:24-bookworm

RUN apt-get update \
  && apt-get install -y --no-install-recommends \
    bubblewrap dbus-x11 gnome-keyring keyutils libsecret-tools openssh-client procps rsync sudo systemd \
  && apt-get purge -y git git-man \
  && rm -rf /var/lib/apt/lists/*

COPY --from=git-build /out/usr/local/ /usr/local/
COPY --from=openssh-build /out/opt/ /opt/

RUN npm install --global pnpm@10.11.0

RUN useradd --create-home --shell /bin/bash dev \
  && useradd --create-home --shell /bin/bash agent \
  && printf 'dev ALL=(ALL) NOPASSWD:ALL\n' >/etc/sudoers.d/dev \
  && chmod 0440 /etc/sudoers.d/dev \
  && install -d -o dev -g dev -m 0755 /work /pnpm-store

COPY linux/install-two-identity.sh /usr/local/sbin/install-two-identity.sh
RUN bash /usr/local/sbin/install-two-identity.sh agent \
  && bash /usr/local/sbin/install-two-identity.sh agent \
  && test "$(stat -c '%a %U:%G' /var/lib/harpoc /run/harpoc /run/harpoc/agent | tr '\n' ' ')" \
    = "700 harpoc:harpoc 750 harpoc:harpoc-clients 2750 harpoc:agent " \
  && id -nG agent | grep -qw harpoc-clients

ARG GIT_VERSION
RUN set -eu; test "$(command -v git)" = /usr/local/bin/git; \
  test "$(git --version)" = "git version $GIT_VERSION"; \
  test ! -e /usr/bin/git; \
  for user in dev agent harpoc; do test "$(sudo -n -u "$user" -- git --version)" = "git version $GIT_VERSION"; done; \
  test -x /usr/local/libexec/git-core/git-remote-http

USER dev
WORKDIR /work
