#include "gate/replay.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "gate/gate.h"
#include "gate/verdicts.h"
#include "node/product_snt2.h"
#include "plat/plat.h"

static uint8_t fbuf[1 << 22], pay[1 << 16], unitbuf[1 << 20];


typedef struct { char name[64]; int num; } dfile;
static dfile files[512];
static int nfiles;
static void collect(const char *name, uint64_t size, double mtime, void *ctx) {
    (void)size; (void)mtime; (void)ctx;
    if (nfiles < 512) {
        snprintf(files[nfiles].name, sizeof files[0].name, "%s", name);
        files[nfiles++].num = atoi(name + 8);
    }
}
static int by_num(const void *a, const void *b) { return ((const dfile *)a)->num - ((const dfile *)b)->num; }
static void unit_mtime(const char *name, uint64_t size, double mtime, void *ctx) {
    (void)size;
    struct { const char *want; double t; } *c = ctx;
    if (!strcmp(name, c->want)) c->t = mtime;
}

static void no_forward(void *u, const part_rec *r, const uint8_t *raw, size_t n) { (void)u; (void)r; (void)raw; (void)n; }
static void no_deliver(void *u, const char *p) { (void)u; (void)p; }

/* Replay drives the same gate as the daemon: every event goes through gate.ba. */
int replay_run(const replay_opts *o, char *why, size_t wl) {
    arena a;
    if (arena_init(&a, 128u << 20)) { snprintf(why, wl, "out of memory"); return -1; }
    int rc = -1;
    gate_config cfg;
    package pkg;
    contact_plan plan;
    char path[1400];
    double now = o->delivered ? plat_wall() : o->at;
    if (config_load(&a, o->config, &cfg, why, wl)) goto out;
    if (package_load(&a, o->package, now, &cfg, &pkg, why, wl)) goto out;
    config_path(cfg.contact_plan, o->run_dir, path, sizeof path);
    if (contacts_load(path, &plan)) { snprintf(why, wl, "cannot read contact plan %s", path); goto out; }
    const char *outs[] = {"tier1/verdicts.jsonl", "tier2/verdicts.jsonl", "gate/verdicts.jsonl", "gate/decisions.ba",
                          "gate/audit.jsonl", "gate/quarantine/index.jsonl"};
    for (int i = 0; i < 6; i++) {
        snprintf(path, sizeof path, "%s/%s", o->out_dir, outs[i]);
        remove(path);
    }
    gate_io io = {no_forward, no_deliver, NULL, 1};
    gate *g = gate_open(&a, &cfg, &pkg, &plan, o->run_dir, o->out_dir, &io, why, wl);
    if (!g) goto out;
    if (o->delivered) {
        char dir[512];
        snprintf(dir, sizeof dir, "%s/n%d/delivered", o->run_dir, cfg.node);
        nfiles = 0;
        if (plat_scan(dir, "testfile", collect, NULL)) { snprintf(why, wl, "cannot read %s", dir); goto out; }
        qsort(files, (size_t)nfiles, sizeof files[0], by_num);
        for (int i = 0; i < nfiles; i++) {
            size_t n = 0;
            if (snprintf(path, sizeof path, "%s/%s", dir, files[i].name) >= (int)sizeof path) continue;
            int64_t fsz = plat_file_size(path);
            int stream = fsz > (int64_t)sizeof unitbuf && strcmp(cfg.product, "snt2");
            if (!stream && plat_read_file(path, unitbuf, sizeof unitbuf, &n)) { snprintf(why, wl, "cannot read %s", path); goto out; }
            if (stream) n = (size_t)fsz;
            struct { const char *want; double t; } mt = {files[i].name, 0};
            plat_scan(dir, files[i].name, unit_mtime, &mt);
            if (gate_delivered(g, path, files[i].name, stream ? NULL : unitbuf, n, mt.t, now)) {
                snprintf(why, wl, "%s: %s", files[i].name, gate_error(g));
                goto out;
            }
        }
    } else {
        snprintf(path, sizeof path, "%s/n%d/features.jsonl", o->run_dir, cfg.node);
        size_t n = 0;
        if (plat_read_file(path, fbuf, sizeof fbuf, &n)) { snprintf(why, wl, "cannot read %s", path); goto out; }
        static uint8_t jmem[1 << 20];
        for (size_t i = 0; i < n;) {
            size_t j = i;
            while (j < n && fbuf[j] != '\n') j++;
            arena ja = {jmem, sizeof jmem, 0};
            char err[160];
            const jval *v = json_parse(&ja, (const char *)fbuf + i, j - i, err, sizeof err);
            i = j + 1;
            if (!v || json_num(json_get(v, "arrival"), 0) > o->at) continue;
            size_t pn = 0;
            const char *pf = json_str(json_get(v, "payload_file"), "");
            snprintf(path, sizeof path, "%s/%s", o->run_dir, pf);
            int have = pf[0] && plat_read_file(path, pay, sizeof pay, &pn) == 0;
            if (gate_recv_record(g, v, have ? pay : NULL, have ? pn : 0)) {
                snprintf(why, wl, "recv: %s", gate_error(g));
                goto out;
            }
        }
        if (o->checkpoint && gate_contact_end(g, o->checkpoint, o->at)) {
            snprintf(why, wl, "contact end: %s", gate_error(g));
            goto out;
        }
    }
    gate_close(g);
    rc = 0;
out:
    arena_free(&a);
    return rc;
}

int cmd_replay(int argc, char **argv) {
    replay_opts o = {NULL, NULL, NULL, NULL, 1e18, NULL, 0};
    for (int i = 1; i < argc; i++) {
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(argv[i], "--delivered")) { o.delivered = 1; continue; }
        if (!v) break;
        if (!strcmp(argv[i], "--config")) o.config = v;
        else if (!strcmp(argv[i], "--package")) o.package = v;
        else if (!strcmp(argv[i], "--run-dir")) o.run_dir = v;
        else if (!strcmp(argv[i], "--out-dir")) o.out_dir = v;
        else if (!strcmp(argv[i], "--at")) o.at = atof(v);
        else if (!strcmp(argv[i], "--checkpoint")) o.checkpoint = v;
        else { fprintf(stderr, "annexa-node replay: unknown option %s\n", argv[i]); return 1; }
        i++;
    }
    if (!o.config || !o.package || !o.run_dir) {
        fprintf(stderr, "usage: annexa-node replay --config F --package P --run-dir D [--at T --checkpoint CP | --delivered] [--out-dir O]\n");
        return 1;
    }
    if (!o.out_dir) o.out_dir = o.run_dir;
    char why[256];
    if (replay_run(&o, why, sizeof why)) { fprintf(stderr, "annexa-node replay: %s\n", why); return 1; }
    return 0;
}
