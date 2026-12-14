FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential ca-certificates clang cmake curl file git patchelf pkg-config \
    libclang-dev libssl-dev libvncserver-dev freerdp3-dev libwinpr3-dev \
    libsmbclient-dev libgtk-3-dev libglib2.0-dev libwayland-dev libxkbcommon-dev \
    libfontconfig1-dev libfreetype-dev libx11-dev libx11-xcb-dev libxcb-shape0-dev \
    libxcb-xfixes0-dev libudev-dev libdbus-1-dev zsync squashfs-tools \
    && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/rust-cargo
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
    sh -s -- -y --profile minimal --default-toolchain 1.100.0 \
    && ln -s "$(find /opt/rustup/toolchains -mindepth 1 -maxdepth 1 -type d -print -quit)" /opt/toolchain
ENV PATH=/opt/toolchain/bin:$PATH



RUN git clone --depth 1 --branch LibVNCServer-0.9.15 https://github.com/LibVNC/libvncserver.git /tmp/libvncserver \
    && test "$(git -C /tmp/libvncserver rev-parse HEAD)" = 9b54b1ec32731bd23158ca014dc18014db4194c3 \
    && cmake -S /tmp/libvncserver -B /tmp/libvncserver-build \
      -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
      -DWITH_EXAMPLES=OFF -DWITH_TESTS=OFF -DBUILD_SHARED_LIBS=ON \
    && cmake --build /tmp/libvncserver-build --parallel 4 \
    && cmake --install /tmp/libvncserver-build \
    && find /usr/lib -name 'libvncclient.so*' -delete && ldconfig \
    && rm -rf /tmp/libvncserver /tmp/libvncserver-build
ENV PKG_CONFIG_PATH=/usr/local/lib/pkgconfig:/usr/local/lib/x86_64-linux-gnu/pkgconfig:/usr/local/lib/aarch64-linux-gnu/pkgconfig
