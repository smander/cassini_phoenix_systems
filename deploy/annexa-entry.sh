#!/bin/sh
# annexa's entry script for the demo: runs one cfdpd per pass. $CONTROL/current names the pass; a new id
# stops the running daemon and starts one for the new pass, $CONTROL/<id>/end stops it. Everything the daemon
# writes goes to $RECORDS/<id>/; $RECORDS/<id>/exit holds its exit code.
# The script prunes $RECORDS (it is the only writer there): when a pass starts or ends, every pass folder but the
# running one loses inbox/ and quarantine/ (the files the gate delivered and kept back; the scoring reads only gate/
# and content/*/gate/), and only the newest $KEEP pass folders stay. Pass ids are YYYYMMDDTHHMMSSZ-<dataset>, so
# the order of their names is the order of time.
ANNEXA_BIN=${ANNEXA_BIN:-annexa-node}
PACKAGE=${PACKAGE:-/opt/annexa/cfdp/gate.json}
CONFIG=${CONFIG:-/opt/annexa/gate-cfdp.json}
CONTENT_PACKAGE=${CONTENT_PACKAGE:-/opt/annexa/s1/gate-s1-v1.json}
CONTROL=${CONTROL:-/run/control}
RECORDS=${RECORDS:-/run/records}
LISTEN=${LISTEN:-4100}
FORWARD=${FORWARD:-ground:4200}
RATE=${RATE:-4000000}
KEEP=${KEEP:-20}
LC_ALL=C; export LC_ALL   # the order of names in a glob

pid=""      # the running daemon's pid
running=""  # and its pass id
seen=""     # the last id acted on
noplan=""   # the id whose missing plan was logged

# stop the daemon (TERM, wait) and write its exit code
stop() {
    [ -n "$pid" ] || return 0
    kill -TERM "$pid" 2>/dev/null
    wait "$pid"
    printf '%s\n' "$?" > "$RECORDS/$running/exit"
    pid=""
}

# prune $RECORDS; $1 is the running pass's id (or empty), which is never touched
prune() {
    n=0
    for d in "$RECORDS"/*; do [ -d "$d" ] && n=$((n + 1)); done
    for d in "$RECORDS"/*; do
        [ -d "$d" ] || continue
        [ "${d##*/}" = "$1" ] && continue
        if [ "$n" -gt "$KEEP" ]; then
            rm -rf "$d"
            n=$((n - 1))
        else
            rm -rf "$d/inbox" "$d/quarantine"
        fi
    done
}

plain() {
    case "$1" in
        ""|.|..|*[!A-Za-z0-9._-]*) return 1 ;;
    esac
    return 0
}

trap 'stop; exit 0' TERM INT

while :; do
    id=""
    [ -f "$CONTROL/current" ] && read -r id < "$CONTROL/current"
    if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
        stop   # it exited by itself
        prune ""
    fi
    # an id whose end file exists is a pass that is over (a restart finds the last one in current): left alone
    if plain "$id" && [ "$id" != "$seen" ] && [ ! -e "$CONTROL/$id/end" ]; then
        stop
        mkdir -p "$RECORDS/$id"
        if [ -f "$CONTROL/$id/pass-plan.json" ]; then
            seen=$id
            prune "$id"
            "$ANNEXA_BIN" cfdpd --package "$PACKAGE" --config "$CONFIG" \
                --pass-plan "$CONTROL/$id/pass-plan.json" --content-package "$CONTENT_PACKAGE" \
                --listen "$LISTEN" --forward "$FORWARD" --out-dir "$RECORDS/$id" --rate "$RATE" \
                > "$RECORDS/$id/cfdpd.log" 2>&1 &
            pid=$!
            running=$id
        elif [ "$noplan" != "$id" ]; then
            noplan=$id
            echo "annexa-entry: no pass plan for $id, no daemon started" > "$RECORDS/$id/cfdpd.log"
        fi
    fi
    if [ -n "$pid" ] && [ -f "$CONTROL/$running/end" ]; then
        stop
        prune ""
    fi
    sleep 0.2
done
