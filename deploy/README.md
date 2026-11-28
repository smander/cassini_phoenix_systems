# deploy

The demo as four containers: a satellite that sends a dataset's captures, annexa (the gate), a ground station that receives what annexa lets through, and the web page that starts a pass and shows it live. The pieces are in [mission-control](../mission-control/README.md); the datasets are described in [datasets](../datasets/README.md).

    satellite --UDP 4100--> annexa --UDP 4200--> ground          web (8080/tcp) -- control -- satellite (4300/tcp)

## Files

- `annexa.Dockerfile`: `annexa-demo/annexa`. Builds `annexa-node` with `make -C annexa`, builds the live CFDP package (`enforce_package.py`: every tier in enforce mode, then `annexa-node rehash`), and runs `annexa-entry.sh`.
- `mission-control.Dockerfile`: `annexa-demo/mission-control`, one image for satellite, ground and web (python3, numpy, scipy, Pillow).
- `docker-compose.yml`: the four services, project name `annexa-demo`. Every service has `init: true` (a small init as PID 1 passes signals on and reaps exited children), `pull_policy: build` (the images are built here and never pulled, though their names look like registry names) and `restart: "no"`.
- `docker-compose.server.yml`: for the internet-facing server, added on top of the main file: `restart: unless-stopped` for the four services.
- `gate-cfdp.json`: annexa's config (`idle_close_s` 3). `annexa-entry.sh`: starts one daemon per pass.
- `../.dockerignore`: keeps `.git`, `runs`, `datasets`, `build`, `annexa/build` and the like out of the build context.

Both images are `debian:bookworm-slim` and run as uid 1000.

## Start and stop

From the project root (the dataset `sample` is in git, so a first run needs nothing else):

    mkdir -p runs/demo/control runs/demo/records runs/demo/ground runs/demo/reports
    rm -f runs/demo/control/current
    docker compose -p annexa-demo -f deploy/docker-compose.yml up -d --build
    # open http://localhost:8080, choose a dataset, press "Start pass"
    docker compose -p annexa-demo -f deploy/docker-compose.yml down

`down` leaves the folders below as they are, and `control/current` names the last pass; the `rm -f` before `up` makes sure a restart does not treat that pass as a new one (annexa and ground also ignore a `current` whose pass has its `end` file, but remove it anyway). `sh tests/demo-e2e.sh` does the whole cycle on `sample` and checks the totals; it needs about 4 GB free for the images and is not part of `make test`. `DATASET=product DEMO_WAIT_S=1500 sh tests/demo-e2e.sh` runs a prepared product instead (its pass takes longer than the default 600 s wait), and `DEMO_KEEP_UP=1` leaves the containers up at the end so the page can be looked at.

Starting or stopping the demo never touches the ION test bed: the demo has its own project name (`annexa-demo`), its own networks and no `container_name`, so `docker compose` of the ION test bed (project `annexa`) is a different project. Always give `-p annexa-demo`.

Settings, as environment variables of `docker compose`: `DEMO_PORT` (published web port, default 8080), `DEMO_RUNS` (default `../runs/demo`, relative to `deploy/`), `DEMO_DATASETS` (default `../datasets`).

## Folders

| Host folder | annexa | satellite | ground | web |
|---|---|---|---|---|
| `runs/demo/control` | read-only | | read-only | read-write |
| `runs/demo/records` | read-write | | | read-only |
| `runs/demo/ground` | | | read-write | read-only |
| `runs/demo/reports` | | | | read-write |
| `datasets` | | read-only | | read-only |

Inside the containers they are `/run/demo/{control,records,ground,reports}` and `/data/datasets`, the same path in every container that mounts them. annexa mounts only `control` (read-only) and `records`: `answers.json` of a dataset is in `datasets/` and in no folder annexa can reach, and `control/<pass>/` holds only the pass plan and the annotation files it names. `tests/demo-e2e.sh` checks, as root in the annexa container, that `find /` (the mounted `control` and `records` included, `/proc`, `/sys` and `/dev` skipped) finds no `answers.json`.

Three internal networks keep the paths apart: `uplink` (satellite, annexa), `downlink` (annexa, ground) and `ctl` (web, satellite). annexa is on `uplink` and `downlink` only, so it reaches the satellite and the ground and nothing else, web in particular: web's pages carry rows derived from the answers. Only web is also on `front`, a network that is not internal, to publish its port, so web has outbound access. The satellite's control port (4300/tcp) is not published.

## On a Linux server

uid 1000 writes in the folders, so they must be writable by it:

    sudo chown -R 1000:1000 runs/demo

(Docker Desktop on a Mac needs no `chown`.) `datasets/` is read-only for every container and may belong to anyone who can read it.

On the server, start the demo with the server file added, so that the containers come back after a crash or a reboot:

    docker compose -p annexa-demo -f deploy/docker-compose.yml -f deploy/docker-compose.server.yml up -d --build

A web server that restarts while a pass runs cannot go on with it: on start-up it ends the pass that `control/current` names when that pass has no `reports/<id>/pass.json` (it touches `control/<id>/end`), so annexa and the ground do not take it up again, and the page shows no pass running.

The ground asks for an 8 MiB UDP receive buffer (`SO_RCVBUF`), and Linux gives at most `net.core.rmem_max` (often 208 KiB), without an error. The ground's log says at start what it got (`docker compose -p annexa-demo logs ground`: "receive buffer: asked for 8388608 octets, got N"; Linux reports twice what it set). Raise the limit on the host, before `up`:

    sudo sysctl -w net.core.rmem_max=8388608
    echo 'net.core.rmem_max = 8388608' | sudo tee /etc/sysctl.d/90-annexa-demo.conf   # kept after a reboot

Then run `sh tests/demo-e2e.sh` on the server once: it fails unless its pass has `lost_to_ground` 0 (datagrams that annexa forwarded and the ground did not count, which is what a buffer too small loses).

## The neural decision

The neural decision of a pass is chosen on the page beside the dataset; `DEMO_NEURO_MODE` (default `report`) is the one the page starts with: `report` shows the neural check's alarms and leaves the decision to annexa, `either` keeps a file back when annexa or the neural check flags it, `both` lets the neural check keep a file back only when a rule also fired on it. The neural check scores what the ground received, so a file it keeps back is recorded as kept back, not stopped. A file it does not score says why (not measurement data, another data take, kept back by the rules, not received, too short to score, does not parse, no model).

## Speed

Two rates set how fast a pass goes, both in octets per second and both read by every container that needs them (the web server's waits follow them too): `DEMO_SAT_RATE`, the satellite's send rate (default 8000000), and `DEMO_FWD_RATE`, the rate annexa forwards a delivered transfer at (default 4000000). For example `DEMO_FWD_RATE=8000000 docker compose -p annexa-demo -f deploy/docker-compose.yml up -d`.

Measured on Docker Desktop on a Mac (receive buffer 425984 octets, folders shared with macOS): at 8000000 up, nothing was lost to annexa on the sample or on the 1.2 GB product stretch (`--limit 19`); at a forward rate of 8000000 the ground lost 324 of 1.25 million datagrams on the product, and at 16000000 it lost 136 on part of it, while 4000000 lost nothing. The ground is the slow end: a Python receiver whose buffer fills while it writes to the shared folders. A product pass at the defaults takes about 11 minutes, picture included. On a Linux server with `net.core.rmem_max` raised (above), try a higher `DEMO_FWD_RATE` and keep it only if `sh tests/demo-e2e.sh` with `DATASET=product` still shows `lost_to_ground` 0.

Only the newest 20 passes stay: each container prunes the folder it writes (annexa `records/`, the ground `ground/`, web `reports/` and `control/`), and annexa deletes the `inbox/` and `quarantine/` of every pass but the running one, which hold the files it delivered and kept back (about the size of the product for a product pass). What a pass keeps after that is small: for the `sample` dataset (700 generated packets with its ION section) about 1.3 MB in `records` (`gate/` and `content/`; measured on `build/tmp/pass-local/` after `sh tests/pass_local.sh`, where `inbox/` and `quarantine/` held another 5.4 MB), 0.4 MB in `ground`, 0.1 MB in `control` and `reports`. The web server refuses a start (503) while `runs/demo` has less than 2 GB free, and (429) within 30 s of the end of the last pass. The numbers are `KEEP` in annexa's environment, `--keep` of the ground, and `--keep`, `--min-free-gb` and `--gap-s` of web.

The web server limits each address to 4 live viewers and 32 connections. That assumes the port is published directly to its visitors: behind a reverse proxy every visitor has the proxy's address, so they would share those limits. Publish the port directly, or take the limits in the proxy.

## More datasets on the server

Only `sample` is in git. Prepare the others on the server, in `datasets/` (a dataset takes about the size of what it carries, and `prepare.py` refuses when less than 6 GB would stay free; see [datasets](../datasets/README.md)):

    python3 prepare/prepare.py attacks --packets 3000 --isp PRODUCT/measurement/FILE.dat --annot PRODUCT/annotation/FILE.xml --out datasets/attacks

The page lists the datasets `datasets/` holds when it is loaded, except those with the role `train` or `validate` (they are for the neural check's training, not for passes).

Prepare a product with `--picture` in the mission-control image, not on the host. The pass checks that every burst it focuses from what reached the ground is identical, to the bit, to the same burst in the dataset's reference, and the two are only identical when one numpy made both: a reference made on a Mac gave "0 of 42" in the container. From the project root, after a `build`:

    docker run --rm -v "$PWD/datasets:/data/datasets" annexa-demo/mission-control \
        python3 prepare/prepare.py product --safe /data/datasets/raw/PRODUCT.SAFE --pieces vv=1-20,vh=1-19 --role attack \
        --attacks tiers --attack s1d-iw-raw-s-vv-20261118t173833-20261118t173905-005525-00a91d.dat.part020=payload_changed \
        --picture --out /data/datasets/product

`--pieces vv=1-20,vh=1-19` (about 1.3 GB, 48 captures) holds the six tier attacks' pieces of `S1D_IW_RAW__0SDV_20261118T173833_20261118T173905_005525_00A91D_EE9B` and VV piece 20 for `payload_changed`, the attack the rules see only through the published MD5; another product may need other ranges (`prepare.py` says which piece is missing). Every channel's range starts at piece 1, as the picture needs. With `--picture` it needs about 2.7 GB free beyond the 6 GB floor, for a copy of the pieces sent. The `train` and `validate` datasets need no picture and are made on the host (datasets/README.md). A pass of it takes about 11 minutes at the default speed.

The Sentinel-1 products come from the Copernicus Data Space Ecosystem, and the download is your own: `python3 tools/cdse_catalogue.py download NAME` looks a product up in the public catalogue and prints the command, you run it, under your own account and the Copernicus terms. The demo never downloads anything. A page, report or picture of a dataset made from Copernicus data carries the credit line "Contains modified Copernicus Sentinel data 2026."
