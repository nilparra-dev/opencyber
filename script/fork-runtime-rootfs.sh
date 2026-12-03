#!/usr/bin/env bash
# Builds the managed WSL2 rootfs used by `opencyber runtime setup`.
#
# The rootfs contains Ubuntu 24.04, systemd, rootless Podman and cosign. It does not contain the toolbox image:
# setup verifies and pulls the signed image inside the distro, so the rootfs stays small and the image can move
# independently. The workflow uploads the tarball, its SHA-256, its cosign bundle and a manifest.
set -euo pipefail

image="${OPENCYBER_ROOTFS_IMAGE:-ubuntu:24.04}"
name="opencyber-rootfs-build-$$"
root="$(mktemp -d)"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$root"' EXIT

docker run --name "$name" -d --platform linux/amd64 "$image" sleep infinity >/dev/null

docker exec "$name" bash -c '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  aardvark-dns ca-certificates curl dbus dbus-user-session fuse-overlayfs libcap2-bin libpam-systemd \
  netavark passt podman slirp4netns systemd systemd-sysv uidmap
apt-get clean
rm -rf /var/lib/apt/lists/*
rm -f /etc/machine-id
systemd-machine-id-setup

userdel -r ubuntu >/dev/null 2>&1 || true
groupdel ubuntu >/dev/null 2>&1 || true
useradd --uid 1000 --create-home --shell /bin/bash opencyber
# useradd may pre-seed a subuid range on Ubuntu; keep one deterministic range.
touch /etc/subuid /etc/subgid
sed -i "/^ubuntu:/d; /^opencyber:/d" /etc/subuid /etc/subgid
printf "opencyber:100000:65536\n" >> /etc/subuid
printf "opencyber:100000:65536\n" >> /etc/subgid

mkdir -p /etc /home/opencyber/.config/containers
printf "opencyber-runtime-v1\n" > /etc/opencyber-runtime
cat > /etc/wsl.conf <<EOF
[boot]
systemd=true

[user]
default=opencyber
EOF
cat > /home/opencyber/.config/containers/containers.conf <<EOF
[engine]
cgroup_manager = "systemd"
events_logger = "file"

[network]
default_rootless_network_cmd = "pasta"
EOF
cat > /home/opencyber/.config/containers/storage.conf <<EOF
[storage]
driver = "overlay"

[storage.options.overlay]
mount_program = "/usr/bin/fuse-overlayfs"
ignore_chown_errors = "true"
EOF
chown -R opencyber:opencyber /home/opencyber
'

# The runner installs a pinned cosign in an earlier workflow step. Copying the static binary keeps the rootfs
# self-contained, so setup never asks the operator to install cosign on Windows.
docker cp "$(command -v cosign)" "$name:/usr/local/bin/cosign"
docker exec "$name" chmod 0755 /usr/local/bin/cosign

docker stop "$name" >/dev/null
mkdir -p dist
docker export "$name" -o "$root/opencyber-runtime-rootfs.tar"
# Docker bind-mounts these files while the container runs; remove them from the exported rootfs so WSL generates
# them for the imported distro instead of inheriting the build container's network identity.
tar --delete -f "$root/opencyber-runtime-rootfs.tar" etc/hostname etc/hosts etc/resolv.conf 2>/dev/null || true
gzip -9 -c "$root/opencyber-runtime-rootfs.tar" > dist/opencyber-runtime-rootfs.tar.gz
(cd dist && sha256sum opencyber-runtime-rootfs.tar.gz > opencyber-runtime-rootfs.tar.gz.sha256)
