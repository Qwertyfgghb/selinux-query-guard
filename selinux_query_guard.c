#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kputils.h>
#include <linux/kallsyms.h>

KPM_NAME("logkiller_414");
KPM_VERSION("5.0.0");
KPM_AUTHOR("custom");
KPM_DESCRIPTION("Safe RW-only kernel log disabler for Linux 4.14");

static void set_logs_enabled(int enable)
{
    // console_loglevel лежит в обычной RW-секции (.data), запись 100% безопасна
    int *console_loglevel = (int *)kallsyms_lookup_name("console_loglevel");
    if (console_loglevel) {
        *console_loglevel = enable ? 7 : 0;
    }

    // tracing_on также лежит в RW-секции (.data)
    int *tracing_on = (int *)kallsyms_lookup_name("tracing_on");
    if (tracing_on) {
        *tracing_on = enable ? 1 : 0;
    }
}

static long logkiller_init(const char *args, const char *event, void *__user reserved)
{
    set_logs_enabled(0);
    return 0;
}

static long logkiller_control0(const char *args, char *__user out_msg, int outlen)
{
    if (args && args[0] == '1') {
        set_logs_enabled(1);
    } else {
        set_logs_enabled(0);
    }
    return 0;
}

static long logkiller_exit(void *__user reserved)
{
    set_logs_enabled(1);
    return 0;
}

KPM_INIT(logkiller_init);
KPM_CTL0(logkiller_control0);
KPM_EXIT(logkiller_exit);
