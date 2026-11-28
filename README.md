# Cassini Phoenix Systems

A project for the CASSINI Hackathons challenge **Space for Peace & Resilience**.

Project page: <https://taikai.network/cassinihackathons/hackathons/space-for-peace-resilience/projects/cmuyebkis02go12x1zr70l0es/idea>

## What is here

- `prepare/`: the Python package that turns Sentinel-1 data into CFDP transfers, both legal and attacked, for the detector to check. See [prepare/README.md](prepare/README.md).
- `datasets/`: the dataset folders. Only `datasets/sample/` is in git; every other dataset is made locally from a Sentinel-1 product. See [datasets/README.md](datasets/README.md).
- `requirements.txt`: Python dependencies.

## Making a dataset

    python3 prepare/prepare.py attacks --packets 700 --small --out datasets/NAME

`python3 prepare/prepare.py --help` lists the other sets (`recorded`, `product`).
