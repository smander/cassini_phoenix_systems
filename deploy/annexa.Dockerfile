# annexa-demo/annexa: annexa-node and the live CFDP package (every tier in enforce mode), run by deploy/annexa-entry.sh.
# Build from the project root: docker compose -p annexa-demo -f deploy/docker-compose.yml build
FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential python3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY annexa/ annexa/
COPY deploy/ deploy/
RUN make -C annexa \
 && mkdir -p /out/cfdp /out/s1 \
 && cp annexa/build/*/annexa-node /out/annexa-node \
 && python3 deploy/enforce_package.py annexa/constraints/cfdp/gate-cfdp-v2.json /out/cfdp \
 && /out/annexa-node rehash /out/cfdp/gate.json \
 && cp annexa/constraints/s1/* /out/s1/

FROM debian:bookworm-slim
RUN useradd -u 1000 -m annexa \
 && mkdir -p /opt/annexa /run/demo/control /run/demo/records \
 && chown -R 1000:1000 /run/demo
COPY --from=build /out/annexa-node /usr/local/bin/annexa-node
COPY --from=build /out/cfdp/ /opt/annexa/cfdp/
COPY --from=build /out/s1/ /opt/annexa/s1/
COPY deploy/gate-cfdp.json /opt/annexa/gate-cfdp.json
COPY deploy/annexa-entry.sh /opt/annexa/annexa-entry.sh
USER 1000
CMD ["sh", "/opt/annexa/annexa-entry.sh"]
