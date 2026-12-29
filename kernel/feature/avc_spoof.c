#include <linux/atomic.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>

#include <linux/security.h>

#include "feature/avc_spoof.h"
#include "policy/feature.h"
#include "uapi/feature.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "arch.h"

// avc_spoof: rewrite the target SID of SELinux denial audit records for the
// `su` domain to `priv_app`, so denials are not attributed to root. Ported from
// KernelSU-Next (feature ID kept identical for manager compatibility).

static u32 su_sid;
static u32 priv_app_sid;
static atomic_t spoof_disabled = ATOMIC_INIT(1);

static bool ksu_avc_spoof_enabled = true;
static bool avc_boot_completed;

static int avc_spoof_feature_get(u64 *value)
{
    *value = ksu_avc_spoof_enabled ? 1 : 0;
    return 0;
}

static int avc_spoof_feature_set(u64 value)
{
    bool enable = value != 0;

    if (enable == ksu_avc_spoof_enabled) {
        pr_info("avc_spoof: no need to change\n");
        return 0;
    }

    ksu_avc_spoof_enabled = enable;

    if (avc_boot_completed) {
        if (enable)
            ksu_avc_spoof_enable();
        else
            ksu_avc_spoof_disable();
    }

    pr_info("avc_spoof: set to %d\n", enable);
    return 0;
}

static const struct ksu_feature_handler avc_spoof_handler = {
    .feature_id = KSU_FEATURE_AVC_SPOOF,
    .name = "avc_spoof",
    .get_handler = avc_spoof_feature_get,
    .set_handler = avc_spoof_feature_set,
};

static int avc_get_sid(void)
{
    int err;

    err = security_secctx_to_secid("u:r:su:s0", strlen("u:r:su:s0"), &su_sid);
    if (err) {
        pr_info("avc_spoof/get_sid: su_sid not found!\n");
        return -1;
    }
    pr_info("avc_spoof/get_sid: su_sid: %u\n", su_sid);

    err = security_secctx_to_secid("u:r:priv_app:s0:c512,c768", strlen("u:r:priv_app:s0:c512,c768"), &priv_app_sid);
    if (err) {
        pr_info("avc_spoof/get_sid: priv_app_sid not found!\n");
        return -1;
    }
    pr_info("avc_spoof/get_sid: priv_app_sid: %u\n", priv_app_sid);
    return 0;
}

static void avc_handle_slow_avc_audit(u32 *tsid)
{
    if (atomic_read(&spoof_disabled))
        return;

    if (*tsid == su_sid) {
        pr_info("avc_spoof/slow_avc_audit: replacing su_sid: %u with priv_app_sid: %u\n", su_sid, priv_app_sid);
        *tsid = priv_app_sid;
    }
}

#ifdef CONFIG_KPROBES
static struct kprobe *slow_avc_audit_kp;

static int slow_avc_audit_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
    if (atomic_read(&spoof_disabled))
        return 0;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
    avc_handle_slow_avc_audit((u32 *)&PT_REGS_PARM2(regs));
#else
    avc_handle_slow_avc_audit((u32 *)&PT_REGS_PARM3(regs));
#endif
    return 0;
}

static void destroy_kprobe(struct kprobe **kp_ptr)
{
    struct kprobe *kp = *kp_ptr;

    if (!kp)
        return;
    unregister_kprobe(kp);
    synchronize_rcu();
    kfree(kp);
    *kp_ptr = NULL;
}

static struct kprobe *init_kprobe(const char *name, kprobe_pre_handler_t handler)
{
    struct kprobe *kp = kzalloc(sizeof(struct kprobe), GFP_KERNEL);
    int ret;

    if (!kp)
        return NULL;
    kp->symbol_name = name;
    kp->pre_handler = handler;

    ret = register_kprobe(kp);
    pr_info("avc_spoof: register_%s kprobe: %d\n", name, ret);
    if (ret) {
        kfree(kp);
        return NULL;
    }
    return kp;
}
#endif // CONFIG_KPROBES

void ksu_avc_spoof_disable(void)
{
#ifdef CONFIG_KPROBES
    pr_info("avc_spoof/exit: unregister slow_avc_audit kprobe!\n");
    destroy_kprobe(&slow_avc_audit_kp);
#endif
    atomic_set(&spoof_disabled, 1);
    pr_info("avc_spoof/exit: slow_avc_audit spoofing disabled!\n");
}

void ksu_avc_spoof_enable(void)
{
    if (avc_get_sid()) {
        pr_info("avc_spoof/init: sid grab fail!\n");
        return;
    }

#ifdef CONFIG_KPROBES
    pr_info("avc_spoof/init: register slow_avc_audit kprobe!\n");
    slow_avc_audit_kp = init_kprobe("slow_avc_audit", slow_avc_audit_pre_handler);
#endif
    atomic_set(&spoof_disabled, 0);
    pr_info("avc_spoof/init: slow_avc_audit spoofing enabled!\n");
}

void ksu_avc_spoof_late_init(void)
{
    avc_boot_completed = true;

    if (ksu_avc_spoof_enabled)
        ksu_avc_spoof_enable();
}

void __init ksu_avc_spoof_init(void)
{
    if (ksu_register_feature_handler(&avc_spoof_handler))
        pr_err("Failed to register avc_spoof feature handler\n");

    if (ksu_avc_spoof_enabled && !ksu_late_loaded)
        ksu_avc_spoof_enable();
}

void ksu_avc_spoof_exit(void)
{
    ksu_avc_spoof_disable();
    ksu_unregister_feature_handler(KSU_FEATURE_AVC_SPOOF);
}
