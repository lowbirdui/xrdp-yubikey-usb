"""Prüft die tatsächlichen C-Framingfunktionen eines ausgepackten, gepatchten SRPM."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def function(source, name):
    expression = rf"^static int\n{name}\([^{{]*\)\n\{{.*?^\}}"
    found = re.findall(expression, source, re.MULTILINE | re.DOTALL)
    if len(found) != 1:
        raise ValueError(f"Unbekannter Funktionsaufbau: {name}")
    return found[0]


SUPPORT = r"""
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#define XRDPAPI_DVC_PDU_MAX 1000000
#define TRANS_STATUS_UP 1
#define TRANS_STATUS_DOWN 0
struct stream { unsigned char data[64]; size_t pos; };
struct xrdp_api_data { int remaining, waiting_close, chan_id; };
struct trans { void *callback_data; int status; struct stream out, captured; };
struct channel { int framed_api; struct trans *xrdp_api_trans; } g_drdynvcs[2];
static struct trans *get_api_trans_from_chan_id(int id)
{
    return g_drdynvcs[id].xrdp_api_trans;
}
static struct stream *trans_get_out_s(struct trans *t, int n)
{
    if (n < 0 || (size_t)n > sizeof(t->out.data)) return NULL;
    t->out.pos = 0;
    return &t->out;
}
static int trans_write_copy(struct trans *t)
{
    if (t->captured.pos + t->out.pos > sizeof(t->captured.data)) return 1;
    memcpy(t->captured.data + t->captured.pos, t->out.data, t->out.pos);
    t->captured.pos += t->out.pos;
    return 0;
}
static void out_uint32_le(struct stream *s, unsigned int v)
{
    for (int i = 0; i < 4; ++i) s->data[s->pos++] = (unsigned char)(v >> (8*i));
}
static void out_uint8a(struct stream *s, const void *p, size_t n)
{
    memcpy(s->data + s->pos, p, n);
    s->pos += n;
}
#define s_mark_end(s) ((void)(s))
"""

DRIVER = r"""
int main(void)
{
    int failures = 0;
    const unsigned char expected[] = {4,0,0,0,65,66,67,68,0,0,0,0};
    for (int interrupted = 0; interrupted <= 1; ++interrupted)
    {
        struct xrdp_api_data ad = {.chan_id = 1};
        struct trans t = {.callback_data = &ad, .status = TRANS_STATUS_UP};
        size_t expected_length = interrupted ? 6 : sizeof(expected);
        g_drdynvcs[1] = (struct channel){.framed_api=1, .xrdp_api_trans=&t};
        framed_dvc_fragment(&t, "AB", 2, 4, 1);
        if (!interrupted) framed_dvc_fragment(&t, "CD", 2, 0, 0);
        ad.waiting_close = 1;
        my_api_close_response(1);
        int valid = t.captured.pos == expected_length &&
                    memcmp(t.captured.data, expected, expected_length) == 0 &&
                    t.status == (interrupted ? TRANS_STATUS_DOWN : TRANS_STATUS_UP) &&
                    ad.chan_id == -1 && g_drdynvcs[1].xrdp_api_trans == NULL;
        printf("{\"case\":\"%s\",\"bytes\":%zu,\"expected_bytes\":%zu,"
               "\"socket_up\":%s,\"result\":\"%s\"}\n",
               interrupted ? "close-during-message" : "close-between-messages",
               t.captured.pos, expected_length, t.status ? "true" : "false",
               valid ? "PASS" : "FAIL");
        failures += !valid;
    }
    return failures != 0;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chansrv", type=Path)
    args = parser.parse_args()
    source = args.chansrv.read_text(encoding="utf-8")
    parts = [SUPPORT, function(source, "framed_dvc_fragment"),
             function(source, "my_api_close_response"), DRIVER]
    with tempfile.TemporaryDirectory() as work:
        unit = Path(work) / "framing.c"
        program = Path(work) / "framing"
        unit.write_text("\n".join(parts), encoding="utf-8")
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        "-o", str(program), str(unit)], check=True)
        return subprocess.run([str(program)], check=False).returncode


if __name__ == "__main__":
    raise SystemExit(main())
