# syntax=docker/dockerfile:1
#
# ipsd, the Rust IPS sensor, for the honeypot VPS. Build from IPS/:
#
#   docker build -f ipsd/Dockerfile -t ipsd .
#
# Run it on the host's network, alert-only until you have watched what it
# would block. NET_ADMIN is only used in block mode, but the binary carries
# both as file capabilities, so without either of them it does not start; in
# alert mode ipsd drops both once its capture is open:
#
#   docker run -d --name ipsd --network host \
#     --cap-drop ALL --cap-add NET_RAW --cap-add NET_ADMIN \
#     --log-opt max-size=50m \
#     -e IPS_INTERFACE=eth0 -e IPS_MODE=alert \
#     -v ipsd-log:/var/log/ipsd ipsd
#
# NET_RAW captures; NET_ADMIN lets it run nft and conntrack against the
# HOST's firewall (that is what --network host shares). The process is
# not root: the binary carries the two capabilities as file capabilities,
# and ipsd hands them to the firewall tools it runs (src/caps.rs). Undo
# blocks from the host with `docker exec ipsd ipsd unblock --all`, before you
# remove the container: they are the host's and stay.
#
# Ubuntu 24.04 for both stages, pinned by digest (read from the registry on
# 2026-12-14; the tag is a comment for humans). Ubuntu rather than the
# official rust image because the same base is what the VPS runs, so the
# libpcap the binary links against is the one it will find there. The Rust
# toolchain is pinned by version through rustup.
ARG UBUNTU=ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

FROM ${UBUNTU} AS build
ARG RUST_VERSION=1.97.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gcc libc6-dev libpcap-dev \
 && rm -rf /var/lib/apt/lists/*
# Downloaded to a file, not piped to sh: a failed download must fail here,
# not hand sh an empty script that "succeeds".
RUN curl --proto '=https' --tlsv1.2 -sSf -o /tmp/rustup-init \
      "https://static.rust-lang.org/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init" \
 && chmod +x /tmp/rustup-init \
 && /tmp/rustup-init -y --profile minimal --default-toolchain ${RUST_VERSION} \
 && rm /tmp/rustup-init
ENV PATH=/root/.cargo/bin:$PATH
WORKDIR /src/ipsd
COPY ipsd/Cargo.toml ipsd/Cargo.lock ./
COPY ipsd/src ./src
RUN cargo build --release --locked --features live --bin ipsd

FROM ${UBUNTU}
# iptables and ipset: the other backends, and `ipsd unblock` for blocks an
# older ipsd made with them. libcap2-bin is for setcap only; removed again in
# the same layer.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8t64 nftables conntrack iptables ipset libcap2-bin \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --no-create-home --shell /usr/sbin/nologin ipsd \
 && install -d -o ipsd -g ipsd /var/log/ipsd \
 && install -d -m 0755 /etc/ipsd
COPY --from=build /src/ipsd/target/release/ipsd /usr/local/bin/ipsd
# --chmod: the file arrives with the checkout's mode, which may be 0600.
# The directory exists already: --chmod would apply to one COPY creates.
COPY --chmod=0644 Configurations/rules.json /etc/ipsd/rules.json
RUN setcap cap_net_admin,cap_net_raw+eip /usr/local/bin/ipsd \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y

USER ipsd
ENV IPS_MODE=alert \
    IPS_LOG_FILE=/var/log/ipsd/ips_events.log \
    IPS_FIREWALL=nftables
VOLUME /var/log/ipsd
ENTRYPOINT ["/usr/local/bin/ipsd"]
CMD ["run", "--rules", "/etc/ipsd/rules.json"]
