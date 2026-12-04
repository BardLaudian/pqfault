FROM ubuntu:24.04
RUN apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils python3-pexpect iproute2 iptables tcpdump curl socat openssl >/dev/null 2>&1; qemu-system-x86_64 --version | head -1
