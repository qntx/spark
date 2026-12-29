# Pinned hermetic builder for the committed spark.wasm artifact. LLVM's wasm32
# codegen depends on the compiler host (x86_64-linux and aarch64-darwin rustc
# 1.100.0 produce different modules from identical sources), so the image digest
# pins the linux/amd64 toolchain and the wrapper always runs it with
# --platform linux/amd64 — CI and developer machines produce byte-identical
# output.
FROM rust:1.100.0-slim@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67

ARG BINARYEN_VERSION=132
ARG BINARYEN_SHA256=195ddc94f9bc89f45abdabb0b9eea86023d727ba90eac8b35b80f2544fc30572

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl openssl \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add wasm32-unknown-unknown \
 && curl -fsSL -o /tmp/binaryen.tar.gz \
    "https://github.com/WebAssembly/binaryen/releases/download/version_${BINARYEN_VERSION}/binaryen-version_${BINARYEN_VERSION}-x86_64-linux.tar.gz" \
 && echo "${BINARYEN_SHA256}  /tmp/binaryen.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/binaryen.tar.gz -C /opt \
 && ln -s "/opt/binaryen-version_${BINARYEN_VERSION}/bin/wasm-opt" /usr/local/bin/wasm-opt \
 && rm /tmp/binaryen.tar.gz

WORKDIR /src
