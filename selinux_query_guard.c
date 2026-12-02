#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kputils.h>
#include <linux/kallsyms.h>
#include <hook.h>
#include <stdarg.h>

KPM_NAME("logkiller_414");
KPM_VERSION("2.1.0");
KPM_AUTHOR("custom");
KPM_DESCRIPTION("Full kernel log killer for Linux 4.14");

static void *orig_vprintk_store = NULL;

asmlinkage int hook_vprintk_store(int facility, int level,
                                  const char *dict, size_t dictlen,
                                  const char *fmt, va_list args)
{
    return 0;
}

static long logkiller_init(const char *args, const char *event, void *__user reserved)
{
    int *console_loglevel = (int *)kallsyms_lookup_name("console_loglevel");
    if (console_loglevel) {
        *console_loglevel = 0;
    }

    int *tracing_on = (int *)kallsyms_lookup_name("tracing_on");
    if (tracing_on) {
        *tracing_on = 0;
    }

    void *target = (void *)kallsyms_lookup_name("vprintk_store");
    if (target) {
        hook_wrap(target, 6, hook_vprintk_store, NULL, NULL);
        orig_vprintk_store = target;
    }

    return 0;
}

static long logkiller_exit(void *__user reserved)
{
    if (orig_vprintk_store) {
        unhook(orig_vprintk_store);
    }
    return 0;
}

KPM_INIT(logkiller_init);
KPM_EXIT(logkiller_exit);
