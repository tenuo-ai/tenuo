# Isolated Linux environment for the real SPIRE interoperability demo.
FROM envoyproxy/envoy:v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb AS envoy
FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50 AS python
FROM rust:1.91-slim@sha256:f75071363e7f4771769d4cf81b1b7b290e607f4d4459e8731f6abdcee9982dc8 AS rust

# Build the native core and Python package from the same checkout. The /work
# mount below must never overlay new Python code onto an older PyPI extension.
FROM python AS wheel-builder
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ENV CARGO_HOME=/usr/local/cargo RUSTUP_HOME=/usr/local/rustup
ENV PATH="/usr/local/cargo/bin:${PATH}"
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir 'maturin==1.16.0'
COPY tenuo-core /src/tenuo-core
COPY tenuo-python /src/tenuo-python
RUN maturin build --release --locked --manifest-path /src/tenuo-python/Cargo.toml \
    --interpreter python --out /wheels

FROM python
COPY --from=wheel-builder /wheels /wheels
ARG TARGETARCH
RUN python -c 'import hashlib, io, os, platform, tarfile, urllib.request; arch=os.environ.get("TARGETARCH") or {"x86_64":"amd64","aarch64":"arm64"}[platform.machine()]; expected={"amd64":"7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5", "arm64":"ba2804905a27ca72b0478ae790b580ea26233abafac7e480bbaf54152d5c2c5b"}[arch]; data=urllib.request.urlopen(f"https://github.com/spiffe/spire/releases/download/v1.16.0/spire-1.16.0-linux-{arch}-musl.tar.gz").read(); assert hashlib.sha256(data).hexdigest()==expected, "SPIRE checksum mismatch"; tarfile.open(fileobj=io.BytesIO(data),mode="r:gz").extractall("/opt",filter="data")'
RUN pip install --no-cache-dir /wheels/*.whl 'cryptography>=42' 'grpcio>=1.60' 'PyJWT>=2.8' uvicorn \
    && rm -rf /wheels
# The other ASGI servers the guide lists, for tests/adapters/test_spiffe_asgi_servers.py.
RUN pip install --no-cache-dir pytest hypercorn gunicorn uvicorn-worker daphne granian
COPY --from=envoy /usr/local/bin/envoy /usr/local/bin/envoy
ENV PATH="/opt/spire-1.16.0/bin:${PATH}"
ENV PYTHONPATH=/work/tenuo-python
WORKDIR /work
CMD ["python", "tenuo-python/examples/spiffe/live_spire.py"]
