#include "cfdp/pdu.h"
#include <string.h>

static uint64_t be(const uint8_t *b, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; i++) v = (v << 8) | b[i];
    return v;
}

uint16_t cf_crc16(const uint8_t *b, size_t n) {
    uint16_t c = 0xFFFF;
    for (size_t i = 0; i < n; i++) {
        c ^= (uint16_t)(b[i] << 8);
        for (int k = 0; k < 8; k++) c = (uint16_t)(c & 0x8000 ? (c << 1) ^ 0x1021 : c << 1);
    }
    return c;
}

uint32_t cf_modular(const uint8_t *f, size_t n) {
    uint32_t sum = 0;
    for (size_t i = 0; i < n; i += 4) {
        uint32_t w = 0;
        for (size_t k = 0; k < 4; k++) w = (w << 8) | (i + k < n ? f[i + k] : 0);
        sum += w;
    }
    return sum;
}

/* an LV string (table 5-2) at d[*at]; 0 if it does not fit in n */
static int lv(const uint8_t *d, size_t n, size_t *at, char out[256], int *len) {
    if (*at >= n) return 0;
    size_t l = d[*at];
    if (*at + 1 + l > n) return 0;
    memcpy(out, d + *at + 1, l);
    out[l] = 0;
    *len = (int)l;
    *at += 1 + l;
    return 1;
}

static int has_ctrl(const char *s, int n) {
    for (int i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F || c == '\\') return 1;
    }
    return 0;
}

/* a path component that is exactly ".." */
static int has_parent(const char *s, int n) {
    for (int i = 0; i < n;) {
        int j = i;
        while (j < n && s[j] != '/') j++;
        if (j - i == 2 && s[i] == '.' && s[i + 1] == '.') return 1;
        i = j + 1;
    }
    return 0;
}

/* the options after the fixed fields: d[0..n). Each is a type, a length and that many octets. */
static void options(cf_pdu *p, const uint8_t *d, size_t n) {
    int fault_locations = 0;
    for (size_t at = 0; at < n;) {
        if (at + 2 > n || at + 2 + d[at + 1] > n) { p->tlv_ok = 0; return; }
        int type = d[at], len = d[at + 1], allowed = 0;
        const uint8_t *v = d + at + 2;
        p->n_tlv++;
        switch (type) {
        case 0x00:                               /* filestore request: action code, first file name, for some a second */
            allowed = p->directive == CF_META;
            p->n_filestore++;
            if (len < 2 || 2 + v[1] > len) p->tlv_ok = 0;
            else if ((v[0] >> 4) >= 2 && (v[0] >> 4) <= 4) {
                int at2 = 2 + v[1];
                if (at2 >= len || at2 + 1 + v[at2] > len) p->tlv_ok = 0;
            }
            break;
        case 0x01: allowed = p->directive == CF_FIN; break;      /* filestore response */
        case 0x02:                               /* message to user */
            allowed = p->directive == CF_META;
            if (len >= 4 && !memcmp(v, "cfdp", 4)) p->n_reserved_msg++;
            break;
        case 0x04:                               /* fault handler override: condition code, handler code */
            allowed = p->directive == CF_META;
            p->n_fault_override++;
            if (len < 1) p->tlv_ok = 0;
            else if ((v[0] & 0xF) == 3) p->n_fault_ignore++;
            break;
        case 0x05: allowed = p->directive == CF_META; break;     /* flow label */
        case 0x06:                               /* entity ID: the fault location of an EOF or Finished that reports an error */
            allowed = (p->directive == CF_EOF || p->directive == CF_FIN) && p->cond != 0 && fault_locations++ == 0;
            break;
        default: break;
        }
        if (!allowed) p->n_tlv_bad++;
        at += 2 + (size_t)len;
    }
}

int cf_decode(const uint8_t *b, size_t avail, cf_pdu *p) {
    memset(p, 0, sizeof *p);
    p->crc_ok = -1;
    p->directive = -1;
    p->tlv_ok = p->nak_ok = 1;
    if (avail < 4) return CF_SHORT;
    p->version = b[0] >> 5;
    p->type = (b[0] >> 4) & 1;
    p->direction = (b[0] >> 3) & 1;
    p->mode = (b[0] >> 2) & 1;
    p->crc_flag = (b[0] >> 1) & 1;
    p->large = b[0] & 1;
    p->data_len = (int)be(b + 1, 2);
    p->seg_ctrl = b[3] >> 7;
    p->id_len = ((b[3] >> 4) & 7) + 1;
    p->seg_meta = (b[3] >> 3) & 1;
    p->seq_len = (b[3] & 7) + 1;
    p->hdr_len = 4 + 2 * (size_t)p->id_len + (size_t)p->seq_len;
    p->total = p->hdr_len + (size_t)p->data_len;
    if (avail < p->hdr_len) return CF_SHORT;
    p->src = be(b + 4, p->id_len);
    p->seq = be(b + 4 + p->id_len, p->seq_len);
    p->dst = be(b + 4 + p->id_len + p->seq_len, p->id_len);
    if (p->total > avail) return CF_TRUNC;
    const uint8_t *d = b + p->hdr_len;
    size_t n = (size_t)p->data_len;
    if (p->crc_flag) {
        if (n < 2) return CF_OK;                 /* body_ok stays 0 */
        n -= 2;
        p->crc_ok = cf_crc16(b, p->total - 2) == (uint16_t)be(b + p->total - 2, 2);
    }
    size_t fss = p->large ? 8 : 4, at = 0;
    if (p->type == 1) {
        if (p->seg_meta) {
            if (n < 1) return CF_OK;
            at = 1 + (size_t)(d[0] & 0x3F);
        }
        if (at + fss > n) return CF_OK;
        p->offset = be(d + at, (int)fss);
        p->data = d + at + fss;
        p->len = n - at - fss;
        p->body_ok = 1;
        return CF_OK;
    }
    if (n < 1) return CF_OK;
    p->directive = d[0];
    const uint8_t *q = d + 1;
    size_t m = n - 1;
    switch (p->directive) {
    case CF_EOF:
        if (m < 5 + fss) break;
        p->cond = q[0] >> 4;
        p->checksum = (uint32_t)be(q + 1, 4);
        p->file_size = be(q + 5, (int)fss);
        p->body_ok = 1;
        options(p, q + 5 + fss, m - 5 - fss);
        break;
    case CF_META:
        if (m < 1 + fss) break;
        p->closure = (q[0] >> 6) & 1;
        p->cksum_type = p->version ? q[0] & 0xF : 0;     /* version 0 has only the modular checksum */
        p->file_size = be(q + 1, (int)fss);
        at = 1 + fss;
        p->body_ok = lv(q, m, &at, p->src_name, &p->src_name_len) && lv(q, m, &at, p->dst_name, &p->dst_name_len);
        if (!p->body_ok) break;
        p->dst_parent = has_parent(p->dst_name, p->dst_name_len);
        p->dst_absolute = p->dst_name_len > 0 && p->dst_name[0] == '/';
        p->name_ctrl = has_ctrl(p->src_name, p->src_name_len) || has_ctrl(p->dst_name, p->dst_name_len);
        options(p, q + at, m - at);
        break;
    case CF_FIN:
        if (m < 1) break;
        p->cond = q[0] >> 4;
        p->delivery_code = (q[0] >> 2) & 1;
        p->file_status = q[0] & 3;
        p->body_ok = 1;
        options(p, q + 1, m - 1);
        break;
    case CF_ACK:
        if (m < 2) break;
        p->acked = q[0] >> 4;
        p->cond = q[1] >> 4;
        p->tx_status = q[1] & 3;
        p->body_ok = 1;
        break;
    case CF_NAK:
        if (m < 2 * fss) break;
        p->scope_start = be(q, (int)fss);
        p->scope_end = be(q + fss, (int)fss);
        p->n_requests = (int)((m - 2 * fss) / (2 * fss));
        p->body_ok = (m - 2 * fss) % (2 * fss) == 0;
        p->nak_ok = p->scope_start <= p->scope_end;
        for (int i = 0; p->body_ok && i < p->n_requests; i++) {
            uint64_t a = be(q + (size_t)(2 + 2 * i) * fss, (int)fss), b2 = be(q + (size_t)(3 + 2 * i) * fss, (int)fss);
            if (a > b2 || a < p->scope_start || b2 > p->scope_end) p->nak_ok = 0;
        }
        break;
    case CF_PROMPT:
        p->body_ok = m >= 1;
        break;
    case CF_KEEPALIVE:
        p->body_ok = m >= fss;
        break;
    default: break;                              /* reserved directive codes: body_ok stays 0 */
    }
    return CF_OK;
}
