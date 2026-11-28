# annexa-demo/mission-control: satellite, ground and web (one image, three commands). The folders keep the project
# layout under /app, because passrun.py and tiers.py find prepare/, tools/ and annexa/constraints/ relative to it.
# The picture of a product pass (tools/s1image.py) decodes the echoes with annexa-node, which it looks for in
# annexa/build/<system>-<machine>/: the build stage makes it there, so the image needs no compiler.
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY annexa/ annexa/
RUN make -C annexa && ls annexa/build/*/annexa-node

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-numpy python3-scipy python3-pil \
    && rm -rf /var/lib/apt/lists/* \
 && useradd -u 1000 -m demo \
 && mkdir -p /run/demo/control /run/demo/records /run/demo/ground /run/demo/reports /data/datasets \
 && chown -R 1000:1000 /run/demo
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY mission-control/ mission-control/
COPY prepare/ prepare/
COPY tools/ tools/
COPY annexa/constraints/ annexa/constraints/
COPY annexa/config/ annexa/config/
COPY --from=build /src/annexa/build/ annexa/build/
USER 1000
