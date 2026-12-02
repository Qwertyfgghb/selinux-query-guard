#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <kputils.h>
#include <linux/kallsyms.h>
#include <hook.h>

KPM_NAME("logkiller_414");
KPM_VERSION("2.2.0");
KPM_AUTHOR("custom");
KPM_DESCRIPTION("Full kernel log killer for Linux 4.14");

static void *orig_vprintk_store = NULL;

// Коллбэк перед вызовом vprintk_store: отменяем выполнение оригинала
static void before_vprintk_store(hook_fargs6_t *args, void *udata)
{
    args->skip_origin = 1; // Пропускаем оригинальную функцию ядра
    args->ret = 0;         // Возвращаем 0 записанных байт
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
        hook_wrap6(target, before_vprintk_store, NULL, NULL);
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
