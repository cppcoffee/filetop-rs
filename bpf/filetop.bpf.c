/* SPDX-License-Identifier: MIT */
/*
 * filetop-rs BPF program.
 *
 * Hooks:
 *   kprobe/vfs_read          – read(2), pread64(2)
 *   kprobe/vfs_write         – write(2), pwrite64(2)
 *   kprobe/vfs_iter_read     – readv(2), preadv(2), preadv2(2)
 *   kprobe/vfs_iter_write    – writev(2), pwritev(2), pwritev2(2)
 *   kprobe/generic_file_splice_read – sendfile source on older kernels
 *   kprobe/filemap_splice_read      – sendfile source on newer kernels
 *   kprobe/do_page_mkwrite          – shared file mmap write faults
 *
 * Graceful fallback: load_and_attach() in bpf.rs skips programs whose
 * attach target is absent on the running kernel.
 *
 * Path resolution: name[] stores only the dentry short name. User space
 * resolves full paths from /proc/<pid>/{fd,map_files}.
 */
/* vmlinux.h defines __u32/__u64 used by the libbpf headers below. */
#include <vmlinux.h>

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#if defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
    unsigned long long regs[31];
    unsigned long long sp;
    unsigned long long pc;
    unsigned long long pstate;
};
#endif
#include <bpf/bpf_tracing.h>

#ifndef __user
#define __user
#endif

const volatile pid_t targ_pid = -1;
const volatile u64 page_size = 4096;

struct key_t {
    u32 pid;
    u32 inode_lo;
    u32 dev;
};

struct val_t {
    u64 rbytes;
    u64 wbytes;
    u64 reads;
    u64 writes;
    char comm[16];
    char name[48];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct key_t);
    __type(value, struct val_t);
} counts SEC(".maps");

/* ── account: called from vfs_read/write/iter/splice hooks ────────────── */

static __always_inline void account(struct file *file, u64 count, int is_read)
{
    if (count == 0) {
        return;
    }

    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (targ_pid >= 0 && pid != (u32)targ_pid) {
        return;
    }

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    umode_t mode = BPF_CORE_READ(inode, i_mode);
    if ((mode & 0170000) != 0100000) { /* S_ISREG */
        return;
    }

    struct key_t key = {
        .pid = pid,
        .inode_lo = (u32)BPF_CORE_READ(inode, i_ino),
        .dev = BPF_CORE_READ(inode, i_sb, s_dev),
    };

    struct val_t zero = {};
    struct val_t *v = bpf_map_lookup_elem(&counts, &key);
    if (!v) {
        if (bpf_map_update_elem(&counts, &key, &zero, BPF_ANY)) {
            return;
        }
        v = bpf_map_lookup_elem(&counts, &key);
        if (!v) {
            return;
        }
        bpf_get_current_comm(&v->comm, sizeof(v->comm));
        struct dentry *dentry;
        BPF_CORE_READ_INTO(&dentry, file, f_path.dentry);
        struct qstr d_name;
        BPF_CORE_READ_INTO(&d_name, dentry, d_name);
        bpf_probe_read_kernel_str(&v->name, sizeof(v->name), d_name.name);
    }

    if (is_read) {
        __sync_fetch_and_add(&v->rbytes, count);
        __sync_fetch_and_add(&v->reads, 1);
    } else {
        __sync_fetch_and_add(&v->wbytes, count);
        __sync_fetch_and_add(&v->writes, 1);
    }
}

/*
 * do_page_mkwrite is the common VM path for a write fault on a shared file
 * mapping. Unlike filemap_dirty_folio, it is specific to mmap writes and also
 * covers filesystems such as ext4 that use their own dirty-folio callback.
 */
static __always_inline void account_mmap(struct vm_fault *vmf)
{
    struct vm_area_struct *vma = BPF_CORE_READ(vmf, vma);
    struct file *file = BPF_CORE_READ(vma, vm_file);

    if (file) {
        account(file, page_size, 0);
    }
}

/* ── vfs_read / vfs_write ──────────────────────────────────────────────── */

SEC("kprobe/vfs_read")
int BPF_KPROBE(trace_read, struct file *file, char __user *buf, size_t count)
{
    account(file, count, 1);
    return 0;
}

SEC("kprobe/vfs_write")
int BPF_KPROBE(trace_write, struct file *file, const char __user *buf,
               size_t count)
{
    account(file, count, 0);
    return 0;
}

/* ── vfs_iter_read / vfs_iter_write (readv/writev family) ──────────────── */

SEC("kprobe/vfs_iter_read")
int BPF_KPROBE(trace_iter_read, struct file *file, struct iov_iter *iter)
{
    account(file, BPF_CORE_READ(iter, count), 1);
    return 0;
}

SEC("kprobe/vfs_iter_write")
int BPF_KPROBE(trace_iter_write, struct file *file, struct iov_iter *iter)
{
    account(file, BPF_CORE_READ(iter, count), 0);
    return 0;
}

/* ── sendfile source reads ─────────────────────────────────────────────── */
/*
 * Kernel and filesystem versions select one of these splice-read helpers.
 * Some kernels export both, so both probes may attach; a given operation
 * follows only the helper selected by that file's operations table.
 */

SEC("kprobe/generic_file_splice_read")
int BPF_KPROBE(trace_splice_read_generic, struct file *in, loff_t *ppos,
               struct pipe_inode_info *pipe, size_t len)
{
    account(in, len, 1);
    return 0;
}

SEC("kprobe/filemap_splice_read")
int BPF_KPROBE(trace_splice_read_filemap, struct file *in, loff_t *ppos,
               struct pipe_inode_info *pipe, size_t len)
{
    account(in, len, 1);
    return 0;
}

/* ── shared file mmap writes ───────────────────────────────────────────── */

SEC("kprobe/do_page_mkwrite")
int BPF_KPROBE(trace_page_mkwrite, struct vm_fault *vmf)
{
    account_mmap(vmf);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
