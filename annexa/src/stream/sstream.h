/* Stream state for one packet file (one channel of one data take): what T1 needs about
 * each stored packet relative to the stream so far, a window of the last steps, and
 * the 64-word sub-commutated ancillary block (S1-IF-ASD-PL-0007 section 3.2.3): one
 * 16-bit word per packet, words 1-22 position/velocity/time, 23-41 attitude, 42-64
 * temperatures. Fixed size, no allocation. */
#ifndef SSTREAM_H
#define SSTREAM_H
#include "ccsds/s1pkt.h"

#define SS_WIN 16
#define SS_RECENT 64

/* one stored packet, relative to the last packet that moved the stream forward */
typedef struct {
    int64_t first, last, seq, spct, prict, d_seq, d_spct, d_prict, d_time_us, same_dtid, same_ecc, same_icid,
            same_rxch, dup, older, lost, widx, prev_widx, sig_type, swath;
} ss_step;

/* one closed run of ancillary words 1..n (complete at 64, or cut short by a refresh) */
typedef struct {
    int64_t n_words, complete, pvt_ok, r_km, v_ms, first, same_stamp, pvt_diff, stamp_back;
} ss_block;

typedef struct {
    int64_t n, gaps, lost, dups, olders, blocks;
    int have_ref, prev_widx;
    s1pkt ref;
    ss_step win[SS_WIN];
    int wn, wnext;
    uint32_t recent[SS_RECENT];
    int rn, rnext;
    uint16_t run[65];
    int run_n;
    uint16_t pvt[23];
    int have_pvt;
    uint64_t stamp;
} sstream;

void sstream_init(sstream *);
/* store one packet; fills its step; returns 1 if it closed an ancillary block (*blk) */
int sstream_add(sstream *, const s1pkt *, ss_step *step, ss_block *blk);
/* the end of the stream: closes the run still open, if any; 1 if it did (*blk) */
int sstream_finish(sstream *, ss_block *blk);
/* the last min(stored, cap) steps, oldest first; only the final one has last = 1 */
int sstream_window(const sstream *, ss_step *out, int cap);
#endif
