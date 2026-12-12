#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/filter.h>
#include <linux/jump_label.h>
#include <linux/kallsyms.h>

/* Stubs for BPF program/verifier ops from 5.10 not present in 4.14 trace/net */
const struct bpf_prog_ops tracing_prog_ops = {};
const struct bpf_verifier_ops tracing_verifier_ops = {};

const struct bpf_prog_ops sk_lookup_prog_ops = {};
const struct bpf_verifier_ops sk_lookup_verifier_ops = {};

const struct bpf_verifier_ops bpf_tcp_congestion_ops = {};

/* BTF sock IDs stub */
u32 btf_sock_ids[MAX_BTF_SOCK_TYPE];

/* XDP dispatcher stub */
DEFINE_BPF_DISPATCHER(xdp)

/* sk_lookup static key stub */
DEFINE_STATIC_KEY_FALSE(bpf_sk_lookup_enabled);

/* bpf_get_prog_name removed/renamed in 5.10 core.c, still called by 4.14 events/core.c */
void bpf_get_prog_name(const struct bpf_prog *prog, char *sym)
{
	const char *end = sym + KSYM_NAME_LEN;

	BUILD_BUG_ON(sizeof("bpf_prog_") +
		     sizeof(prog->tag) * 2 +
		     sizeof(prog->aux->name) > KSYM_NAME_LEN);

	sym += snprintf(sym, KSYM_NAME_LEN, "bpf_prog_");
	sym = bin2hex(sym, prog->tag, sizeof(prog->tag));
	if (prog->aux->name[0])
		snprintf(sym, end - sym, "_%s", prog->aux->name);
	else
		*sym = 0;
}
